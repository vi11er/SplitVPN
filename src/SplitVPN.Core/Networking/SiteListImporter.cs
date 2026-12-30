using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using SplitVPN.Core.Models;

namespace SplitVPN.Core.Networking;

public sealed record SiteImportResult(
    List<DomainRule> Domains,
    List<CidrRule> Cidrs,
    int SkippedLocalOrPrivate,
    int SkippedDuplicates,
    int SkippedInvalid);

public static partial class SiteListImporter
{
    private static readonly IdnMapping Idn = new();

    private static readonly HashSet<string> LoopbackOrSpecial = new(StringComparer.OrdinalIgnoreCase)
    {
        "localhost",
        "127.0.0.1",
        "::1",
        "::",
        "0.0.0.0"
    };

    [GeneratedRegex(@"^[a-z0-9\-\.\*]+$", RegexOptions.CultureInvariant)]
    private static partial Regex ValidDomainCharsRegex();

    public static SiteImportResult ParseText(string rawText, RuleAction defaultAction)
    {
        var rawDomains = new List<string>();
        var rawDomainSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var cidrs = new List<CidrRule>();
        var cidrSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        int skippedLocalOrPrivate = 0;
        int skippedDuplicates = 0;
        int skippedInvalid = 0;

        foreach (var rawLine in rawText.Replace("\r\n", "\n").Split('\n'))
        {
            var line = StripComment(rawLine).Trim();
            if (line.Length == 0)
            {
                continue;
            }

            var tokens = line.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            foreach (var rawToken in tokens)
            {
                var token = rawToken.Trim();
                if (token.Length == 0)
                {
                    continue;
                }

                // Strip optional Clash / v2ray / sing-box prefixes
                token = StripRulePrefix(token);
                if (token.Length == 0)
                {
                    continue;
                }

                if (LoopbackOrSpecial.Contains(token) || token.Contains(':'))
                {
                    skippedLocalOrPrivate++;
                    continue;
                }

                // Check IPv4 / IPv4 CIDR first
                if (CidrAggregator.TryParseCidr(token, allowPrivate: true, out var iv))
                {
                    if (defaultAction == RuleAction.Bypass &&
                        (CidrAggregator.IsPrivateOrReserved(iv.Start) || CidrAggregator.IsPrivateOrReserved(iv.End)))
                    {
                        skippedLocalOrPrivate++;
                        continue;
                    }

                    var normalizedCidr = token.Contains('/')
                        ? NormalizeCidrString(token)
                        : $"{token}/32";

                    if (cidrSet.Add(normalizedCidr))
                    {
                        cidrs.Add(new CidrRule
                        {
                            Cidr = normalizedCidr,
                            Action = defaultAction,
                            Enabled = true,
                            Comment = "Импорт"
                        });
                    }
                    else
                    {
                        skippedDuplicates++;
                    }
                    continue;
                }

                // Also guard against invalid /0 or /1 or IPv4-looking strings with bad masks
                if (token.Contains('/'))
                {
                    skippedInvalid++;
                    continue;
                }

                var normalized = NormalizeDomainToken(token);
                if (normalized is null)
                {
                    skippedInvalid++;
                    continue;
                }

                if (rawDomainSet.Add(normalized))
                {
                    rawDomains.Add(normalized);
                }
                else
                {
                    skippedDuplicates++;
                }
            }
        }

        // Collapse redundant subdomains already covered by a parent wildcard/domain in the same import
        // e.g. www.ok.me when *.ok.me is present, or sub.ru when *.ru is present only if explicit wildcard exists
        var parentWildcardSuffixes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in rawDomains)
        {
            if (d.StartsWith("*.", StringComparison.Ordinal) && !d[2..].Contains('*'))
            {
                parentWildcardSuffixes.Add(d[2..]);
            }
        }

        var domains = new List<DomainRule>(rawDomains.Count);
        foreach (var d in rawDomains)
        {
            if (IsCoveredByParentWildcard(d, parentWildcardSuffixes))
            {
                skippedDuplicates++;
                continue;
            }

            domains.Add(new DomainRule
            {
                Pattern = d,
                Action = defaultAction,
                Enabled = true,
                Category = DefaultPresets.CategoryCustom
            });
        }

        return new SiteImportResult(domains, cidrs, skippedLocalOrPrivate, skippedDuplicates, skippedInvalid);
    }

    public static string ExportToText(IEnumerable<DomainRule> domains, IEnumerable<CidrRule> cidrs)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# SplitVPN — список сайтов и подсетей");
        sb.AppendLine($"# Экспортировано: {DateTime.Now:yyyy-MM-dd HH:mm}");
        sb.AppendLine("# Формат: один домен, маска (*.ru) или IPv4/CIDR на строку. Строки с # игнорируются.");
        sb.AppendLine();

        foreach (var d in domains)
        {
            if (!string.IsNullOrWhiteSpace(d.Pattern))
            {
                sb.AppendLine(d.Enabled ? d.Pattern.Trim() : $"# {d.Pattern.Trim()}");
            }
        }

        var cidrList = cidrs.Where(c => !string.IsNullOrWhiteSpace(c.Cidr)).ToList();
        if (cidrList.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("# IPv4 / CIDR");
            foreach (var c in cidrList)
            {
                sb.AppendLine(c.Enabled ? c.Cidr.Trim() : $"# {c.Cidr.Trim()}");
            }
        }

        return sb.ToString();
    }

    private static string StripComment(string line)
    {
        var hashIdx = line.IndexOf('#');
        if (hashIdx >= 0)
        {
            line = line[..hashIdx];
        }

        var slashIdx = line.IndexOf("//", StringComparison.Ordinal);
        if (slashIdx >= 0)
        {
            line = line[..slashIdx];
        }

        return line;
    }

    private static string StripRulePrefix(string token)
    {
        string[] prefixes = ["domain-suffix:", "domain:", "full:", "geosite:"];
        foreach (var p in prefixes)
        {
            if (token.StartsWith(p, StringComparison.OrdinalIgnoreCase))
            {
                return token[p.Length..].Trim();
            }
        }
        return token;
    }

    private static string NormalizeCidrString(string token)
    {
        var parts = token.Split('/', 2);
        return parts.Length == 2 ? $"{parts[0].Trim()}/{parts[1].Trim()}" : token.Trim();
    }

    private static string? NormalizeDomainToken(string token)
    {
        var t = token.Trim().ToLowerInvariant();
        if (t.StartsWith("http://", StringComparison.Ordinal) || t.StartsWith("https://", StringComparison.Ordinal))
        {
            if (Uri.TryCreate(t, UriKind.Absolute, out var uri))
            {
                t = uri.Host;
            }
            else
            {
                return null;
            }
        }

        t = t.TrimEnd('.');
        if (t.Length == 0)
        {
            return null;
        }

        bool isWildcard = false;
        if (t.StartsWith("*."))
        {
            isWildcard = true;
            t = t[2..];
        }
        else if (t.StartsWith('.'))
        {
            isWildcard = true;
            t = t[1..];
        }
        else if (!t.Contains('.'))
        {
            // Bare TLD like "ru" or "su" -> "*.ru"
            isWildcard = true;
        }

        t = t.Trim('.');
        if (t.Length == 0)
        {
            return null;
        }

        // Convert Unicode/Cyrillic labels to Punycode ASCII (e.g. "рф" -> "xn--p1ai")
        try
        {
            if (t.Any(c => c > 127))
            {
                var labels = t.Split('.');
                for (int i = 0; i < labels.Length; i++)
                {
                    if (labels[i].Any(c => c > 127))
                    {
                        labels[i] = Idn.GetAscii(labels[i]);
                    }
                }
                t = string.Join('.', labels).ToLowerInvariant();
            }
        }
        catch
        {
            return null;
        }

        var result = isWildcard ? $"*.{t}" : t;
        if (!ValidDomainCharsRegex().IsMatch(result))
        {
            return null;
        }

        if (result.Contains(".."))
        {
            return null;
        }

        return result;
    }

    private static bool IsCoveredByParentWildcard(string domain, HashSet<string> parentWildcardSuffixes)
    {
        // Never drop a single-label TLD wildcard like "*.ru"
        if (domain.StartsWith("*."))
        {
            var body = domain[2..];
            // Check if a shorter parent wildcard covers this wildcard (e.g. "*.sub.ru" vs "*.ru" — keep "*.sub.ru" only? No, drop redundant)
            var cur = body;
            while (true)
            {
                int dot = cur.IndexOf('.');
                if (dot < 0)
                {
                    return false;
                }
                cur = cur[(dot + 1)..];
                if (parentWildcardSuffixes.Contains(cur))
                {
                    return true;
                }
            }
        }

        // Concrete domain like "www.ok.me" or "www.rt.com": drop only if a non-TLD parent wildcard (containing a dot, like "ok.me", "rt.com", "rt.rs") covers it
        // (Keep explicit .com/.net/.org etc., and drop subdomains of multi-label wildcards; single-label *.ru isn't in conflict with ok.me anyway)
        var check = domain;
        while (true)
        {
            int dot = check.IndexOf('.');
            if (dot < 0)
            {
                return false;
            }
            check = check[(dot + 1)..];
            if (check.Contains('.') && parentWildcardSuffixes.Contains(check))
            {
                return true;
            }
        }
    }
}
