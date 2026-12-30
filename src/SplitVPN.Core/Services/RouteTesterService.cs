using System.Net;
using System.Net.Sockets;
using SplitVPN.Core.Models;

namespace SplitVPN.Core.Services;

using SplitVPN.Core.Networking;

public sealed record RouteTestVerdict(
    string Input,
    string? ResolvedIp,
    string Verdict,
    string Reason,
    bool GoesViaVpn);

public sealed record ExternalIpCheckResult(
    string RussianPathResult,
    string ForeignPathResult);

public sealed class RouteTesterService
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(8) };

    public async Task<RouteTestVerdict> TestAsync(
        string input,
        AppSettings settings,
        CompiledRoutePlan? activePlan,
        uint? vpnInterfaceIndex,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return new RouteTestVerdict(input, null, "Введите домен или IP", string.Empty, false);
        }

        var trimmed = input.Trim();
        // Strip URL scheme/path if pasted
        if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
            {
                trimmed = uri.Host;
            }
        }

        IPAddress? resolvedIp = null;
        bool isLiteralIp = IPAddress.TryParse(trimmed, out resolvedIp);

        var matcher = new DomainMatcher(settings);
        DomainMatchResult? domainMatch = isLiteralIp ? null : matcher.Match(trimmed);

        if (!isLiteralIp)
        {
            try
            {
                var addrs = await Dns.GetHostAddressesAsync(DomainMatcher.NormalizeDomain(trimmed), ct).ConfigureAwait(false);
                resolvedIp = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
            }
            catch { }
        }

        // 1. Check live Windows routing table if connected
        if (resolvedIp is not null && vpnInterfaceIndex.HasValue)
        {
            var routes = WinIpRouteManager.GetIpv4Routes();
            var best = WinIpRouteManager.FindBestRoute(routes, resolvedIp);
            if (best is not null)
            {
                bool liveViaVpn = best.InterfaceIndex == vpnInterfaceIndex.Value;
                var reason = domainMatch is not null
                    ? $"Активная таблица Windows ({best.DestinationIp}/{best.PrefixLength}) + правило '{domainMatch.MatchedPattern}'"
                    : $"Активная таблица Windows ({best.DestinationIp}/{best.PrefixLength} → {best.NextHopIp})";
                return new RouteTestVerdict(
                    trimmed,
                    resolvedIp.ToString(),
                    liveViaVpn ? "Через VPN" : "Мимо VPN (напрямую)",
                    reason,
                    liveViaVpn);
            }
        }

        // 2. Evaluate against domain rules
        if (domainMatch is not null)
        {
            bool viaVpn = domainMatch.Action == RuleAction.ForceVpn;
            return new RouteTestVerdict(
                trimmed,
                resolvedIp?.ToString(),
                viaVpn ? "Через VPN" : "Мимо VPN (напрямую)",
                $"Совпало правило домена '{domainMatch.MatchedPattern}' ({domainMatch.Category})",
                viaVpn);
        }

        // 3. Evaluate against compiled CIDR sets
        if (resolvedIp is not null && activePlan is not null)
        {
            if (activePlan.ForceVpnSet.Contains(resolvedIp))
            {
                return new RouteTestVerdict(trimmed, resolvedIp.ToString(), "Через VPN", "Входит в список принудительных VPN-подсетей", true);
            }
            if (activePlan.BypassSet.Contains(resolvedIp))
            {
                return new RouteTestVerdict(trimmed, resolvedIp.ToString(), "Мимо VPN (напрямую)", "Входит в базу РФ / игровых ASN / CIDR исключений", false);
            }
        }

        bool defaultViaVpn = settings.RoutingMode == RoutingMode.BypassSelected;
        return new RouteTestVerdict(
            trimmed,
            resolvedIp?.ToString(),
            defaultViaVpn ? "Через VPN (по умолчанию)" : "Мимо VPN (по умолчанию)",
            defaultViaVpn
                ? "Правил нет — режим «Всё через VPN, кроме выбранного»"
                : "Правил нет — режим «Только выбранное через VPN»",
            defaultViaVpn);
    }

    public async Task<ExternalIpCheckResult> CheckExternalIpsAsync(CancellationToken ct = default)
    {
        var ruTask = FetchMyIpRuAsync(ct);
        var foreignTask = FetchForeignIpAsync(ct);
        await Task.WhenAll(ruTask, foreignTask).ConfigureAwait(false);
        return new ExternalIpCheckResult(ruTask.Result, foreignTask.Result);
    }

    private static async Task<string> FetchMyIpRuAsync(CancellationToken ct)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, "https://myip.ru/index_small.php");
            req.Headers.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
            using var resp = await Http.SendAsync(req, ct).ConfigureAwait(false);
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            var match = System.Text.RegularExpressions.Regex.Match(body, @"\b(\d{1,3}(?:\.\d{1,3}){3})\b");
            if (match.Success)
            {
                return $"{match.Groups[1].Value} (myip.ru)";
            }
            return "Не удалось определить IP";
        }
        catch (Exception ex)
        {
            return $"Ошибка: {ex.Message}";
        }
    }

    private static async Task<string> FetchForeignIpAsync(CancellationToken ct)
    {
        try
        {
            var body = await Http.GetStringAsync("https://ipinfo.io/json", ct).ConfigureAwait(false);
            using var doc = System.Text.Json.JsonDocument.Parse(body);
            var ip = doc.RootElement.TryGetProperty("ip", out var ipEl) ? ipEl.GetString() : "?";
            var country = doc.RootElement.TryGetProperty("country", out var cEl) ? cEl.GetString() : string.Empty;
            var city = doc.RootElement.TryGetProperty("city", out var ctEl) ? ctEl.GetString() : string.Empty;
            return $"{ip} ({city}, {country})".Replace("(, )", "").Trim();
        }
        catch
        {
            try
            {
                var ip = (await Http.GetStringAsync("https://api.ipify.org", ct).ConfigureAwait(false)).Trim();
                return $"{ip} (ipify.org)";
            }
            catch (Exception ex2)
            {
                return $"Ошибка: {ex2.Message}";
            }
        }
    }
}
