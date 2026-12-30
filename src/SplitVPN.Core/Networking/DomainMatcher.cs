using System.Globalization;
using System.Text.RegularExpressions;
using SplitVPN.Core.Models;

namespace SplitVPN.Core.Networking;

public sealed record DomainMatchResult(RuleAction Action, string MatchedPattern, string Category);

public sealed class DomainMatcher
{
    private static readonly IdnMapping Idn = new();

    private readonly Dictionary<string, DomainMatchResult> _forceSuffixes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DomainMatchResult> _bypassSuffixes = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<CompiledWildcard> _forceWildcards = new();
    private readonly List<CompiledWildcard> _bypassWildcards = new();

    private sealed record CompiledWildcard(string Pattern, RuleAction Action, string Category, Regex Regex);

    public DomainMatcher(AppSettings settings)
    {
        foreach (var rule in settings.DomainRules)
        {
            if (!rule.Enabled || string.IsNullOrWhiteSpace(rule.Pattern))
            {
                continue;
            }

            var normalized = NormalizeDomain(rule.Pattern);
            if (normalized.Length == 0)
            {
                continue;
            }

            var result = new DomainMatchResult(rule.Action, normalized, rule.Category);

            // Standard domain ("vk.com") or prefix wildcard ("*.ru", "*.rt.com") -> O(labels) suffix dictionary
            if (!normalized.Contains('*'))
            {
                AddSuffix(rule.Action, normalized, result);
            }
            else if (normalized.StartsWith("*.", StringComparison.Ordinal) && !normalized[2..].Contains('*'))
            {
                AddSuffix(rule.Action, normalized[2..], result);
            }
            else
            {
                // Arbitrary wildcard (e.g. "animego.*") -> compiled regex fallback
                var compiled = new CompiledWildcard(normalized, rule.Action, rule.Category, BuildWildcardRegex(normalized));
                if (rule.Action == RuleAction.ForceVpn)
                {
                    _forceWildcards.Add(compiled);
                }
                else
                {
                    _bypassWildcards.Add(compiled);
                }
            }
        }
    }

    private void AddSuffix(RuleAction action, string suffix, DomainMatchResult result)
    {
        var dict = action == RuleAction.ForceVpn ? _forceSuffixes : _bypassSuffixes;
        dict.TryAdd(suffix, result);
    }

    public static string NormalizeDomain(string domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            return string.Empty;
        }

        var d = domain.Trim().TrimEnd('.').ToLowerInvariant();
        if (d.Length == 0)
        {
            return string.Empty;
        }

        if (d.Any(c => c > 127))
        {
            try
            {
                var labels = d.Split('.');
                for (int i = 0; i < labels.Length; i++)
                {
                    if (labels[i].Any(c => c > 127) && !labels[i].Contains('*'))
                    {
                        labels[i] = Idn.GetAscii(labels[i]);
                    }
                }
                d = string.Join('.', labels).ToLowerInvariant();
            }
            catch
            {
                // Keep original lowercase string if invalid punycode input
            }
        }

        return d;
    }

    public static bool MatchesPattern(string domain, string pattern)
    {
        var d = NormalizeDomain(domain);
        var p = NormalizeDomain(pattern);
        if (d.Length == 0 || p.Length == 0)
        {
            return false;
        }

        if (!p.Contains('*'))
        {
            return string.Equals(d, p, StringComparison.OrdinalIgnoreCase) ||
                   d.EndsWith("." + p, StringComparison.OrdinalIgnoreCase);
        }

        if (p.StartsWith("*.", StringComparison.Ordinal) && !p[2..].Contains('*'))
        {
            var suffix = p[2..];
            return string.Equals(d, suffix, StringComparison.OrdinalIgnoreCase) ||
                   d.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase);
        }

        return BuildWildcardRegex(p).IsMatch(d);
    }

    public DomainMatchResult? Match(string domain)
    {
        var normalized = NormalizeDomain(domain);
        if (normalized.Length == 0)
        {
            return null;
        }

        // Precedence: ForceVpn suffix/wildcard > Bypass suffix/wildcard
        var hit = MatchSuffix(_forceSuffixes, normalized);
        if (hit is not null)
        {
            return hit;
        }

        foreach (var w in _forceWildcards)
        {
            if (w.Regex.IsMatch(normalized))
            {
                return new DomainMatchResult(w.Action, w.Pattern, w.Category);
            }
        }

        hit = MatchSuffix(_bypassSuffixes, normalized);
        if (hit is not null)
        {
            return hit;
        }

        foreach (var w in _bypassWildcards)
        {
            if (w.Regex.IsMatch(normalized))
            {
                return new DomainMatchResult(w.Action, w.Pattern, w.Category);
            }
        }

        return null;
    }

    private static DomainMatchResult? MatchSuffix(Dictionary<string, DomainMatchResult> dict, string normalizedDomain)
    {
        if (dict.Count == 0)
        {
            return null;
        }

        // Walk label boundaries: "a.b.vk.com" -> "a.b.vk.com", "b.vk.com", "vk.com", "com"
        int start = 0;
        while (start < normalizedDomain.Length)
        {
            var slice = start == 0 ? normalizedDomain : normalizedDomain[start..];
            if (dict.TryGetValue(slice, out var match))
            {
                return match;
            }

            int dot = normalizedDomain.IndexOf('.', start);
            if (dot < 0)
            {
                break;
            }
            start = dot + 1;
        }

        return null;
    }

    private static Regex BuildWildcardRegex(string normalizedPattern)
    {
        if (normalizedPattern.StartsWith("*.", StringComparison.Ordinal) && !normalizedPattern[2..].Contains('*'))
        {
            var escapedSuffix = Regex.Escape(normalizedPattern[2..]);
            return new Regex($@"^(?:.+\.)?{escapedSuffix}$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
        }

        var body = Regex.Escape(normalizedPattern).Replace(@"\*", ".*");
        return new Regex($"^{body}$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    }
}
