using System.Text;
using System.Text.RegularExpressions;
using SplitVPN.Core.Models;

namespace SplitVPN.Core.Networking;

public sealed record PreparedOvpnResult(
    string RuntimeConfigPath,
    bool RequiresAuthPrompt,
    int StrippedBulkRouteCount);

public static class OpenVpnConfigRewriter
{
    public static bool RequiresCredentials(string ovpnContent)
    {
        foreach (var rawLine in ovpnContent.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.StartsWith('#') || line.StartsWith(';'))
            {
                continue;
            }
            // Match bare "auth-user-pass" without inline block or external file path
            if (Regex.IsMatch(line, @"^auth-user-pass\s*$"))
            {
                return !ovpnContent.Contains("<auth-user-pass>", StringComparison.OrdinalIgnoreCase);
            }
        }
        return false;
    }

    public static PreparedOvpnResult PrepareRuntimeConfig(
        string sourceOvpnPath,
        string profileId,
        int managementPort,
        RoutingMode routingMode,
        string? runtimeDirectory = null,
        bool stripBlockOutsideDns = false)
    {
        if (!File.Exists(sourceOvpnPath))
        {
            throw new FileNotFoundException("Файл .ovpn не найден", sourceOvpnPath);
        }

        var rawContent = File.ReadAllText(sourceOvpnPath, Encoding.UTF8);
        bool requiresAuth = RequiresCredentials(rawContent);
        bool effectiveStripBlockOutsideDns = stripBlockOutsideDns || routingMode == RoutingMode.VpnOnlySelected;

        var rawLines = rawContent.Replace("\r\n", "\n").Split('\n');
        int routeLineCount = rawLines.Count(l =>
        {
            var t = l.TrimStart();
            return t.StartsWith("route ", StringComparison.OrdinalIgnoreCase);
        });
        bool stripBulkRoutes = routeLineCount > 50;
        int strippedCount = 0;

        var outputLines = new List<string>(rawLines.Length + 12);
        bool insideXmlBlock = false;

        foreach (var original in rawLines)
        {
            var trimmed = original.Trim();
            if (trimmed.StartsWith('<') && !trimmed.StartsWith("</") && trimmed.EndsWith('>'))
            {
                insideXmlBlock = true;
                outputLines.Add(original);
                continue;
            }
            if (trimmed.StartsWith("</") && trimmed.EndsWith('>'))
            {
                insideXmlBlock = false;
                outputLines.Add(original);
                continue;
            }

            if (insideXmlBlock)
            {
                outputLines.Add(original);
                continue;
            }

            if (ShouldStripDirective(trimmed, effectiveStripBlockOutsideDns))
            {
                continue;
            }

            if (stripBulkRoutes && trimmed.StartsWith("route ", StringComparison.OrdinalIgnoreCase))
            {
                strippedCount++;
                continue;
            }

            outputLines.Add(original);
        }

        // Insert management and routing mode directives before first XML inline block (e.g., <ca>)
        var injected = new List<string>
        {
            $"management 127.0.0.1 {managementPort}",
            "management-hold",
            "management-signal"
        };

        if (requiresAuth)
        {
            injected.Add("management-query-passwords");
        }

        if (effectiveStripBlockOutsideDns)
        {
            injected.Add("pull-filter ignore \"block-outside-dns\"");
        }

        if (routingMode == RoutingMode.VpnOnlySelected)
        {
            injected.Add("pull-filter ignore \"redirect-gateway\"");
        }

        int insertIdx = outputLines.FindIndex(l => l.TrimStart().StartsWith('<') && !l.TrimStart().StartsWith("</"));
        if (insertIdx < 0)
        {
            insertIdx = outputLines.Count;
        }

        outputLines.InsertRange(insertIdx, injected);

        var dir = runtimeDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SplitVPN",
            "runtime");
        Directory.CreateDirectory(dir);

        var runtimePath = Path.Combine(dir, $"{profileId}.ovpn");
        var utf8NoBom = new UTF8Encoding(false);
        File.WriteAllText(runtimePath, string.Join("\r\n", outputLines) + "\r\n", utf8NoBom);

        return new PreparedOvpnResult(runtimePath, requiresAuth, strippedCount);
    }

    private static bool ShouldStripDirective(string trimmedLine, bool stripBlockOutsideDns)
    {
        if (trimmedLine.Length == 0 || trimmedLine.StartsWith('#') || trimmedLine.StartsWith(';'))
        {
            return false;
        }

        if (stripBlockOutsideDns &&
            (string.Equals(trimmedLine, "block-outside-dns", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(trimmedLine, "ignore-unknown-option block-outside-dns", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(trimmedLine, "setenv opt block-outside-dns", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        string[] directives =
        [
            "management ",
            "management-hold",
            "management-signal",
            "management-query-passwords",
            "route-method ",
            "route-delay ",
            "script-security "
        ];

        foreach (var d in directives)
        {
            if (d.EndsWith(' '))
            {
                if (trimmedLine.StartsWith(d, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            else if (string.Equals(trimmedLine, d, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
