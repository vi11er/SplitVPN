using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using SplitVPN.Core.Models;
using SplitVPN.Core.Storage;

namespace SplitVPN.Core.Networking;

public sealed record CompiledRoutePlan(
    List<CidrBlock> BypassCidrs,
    List<CidrBlock> ForceVpnCidrs,
    IpIntervalSet BypassSet,
    IpIntervalSet ForceVpnSet,
    int RuSubnetCount,
    int GamingPrefixCount,
    int ResolvedDomainIpCount);

public sealed class RouteDatabaseService
{
    private static readonly HttpClient Http = new()
    {
        Timeout = TimeSpan.FromSeconds(18)
    };

    private static readonly string[] RuSources =
    [
        "https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone",
        "https://raw.githubusercontent.com/herrbischoff/country-ip-blocks/master/ipv4/ru.cidr"
    ];

    private readonly SettingsStore _settingsStore;
    private readonly string _ruCachePath;
    private readonly string _asnCachePath;

    public RouteDatabaseService(SettingsStore settingsStore)
    {
        _settingsStore = settingsStore;
        _ruCachePath = Path.Combine(settingsStore.CacheDirectory, "ru-ipv4.txt");
        _asnCachePath = Path.Combine(settingsStore.CacheDirectory, "asns-cache.json");
    }

    public async Task<(int RuCount, int AsnPrefixCount)> RefreshDatabasesAsync(
        AppSettings settings,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        Directory.CreateDirectory(_settingsStore.CacheDirectory);

        progress?.Report("Загрузка российских IPv4-подсетей...");
        int ruCount = 0;
        foreach (var url in RuSources)
        {
            try
            {
                var content = await Http.GetStringAsync(url, ct).ConfigureAwait(false);
                if (content.Length > 10_000)
                {
                    await File.WriteAllTextAsync(_ruCachePath, content, ct).ConfigureAwait(false);
                    ruCount = content.Split('\n', StringSplitOptions.RemoveEmptyEntries)
                        .Count(l => !l.TrimStart().StartsWith('#'));
                    break;
                }
            }
            catch
            {
                // Try next fallback URL
            }
        }

        var asnCache = LoadAsnCache();
        var asns = settings.GamingAsns
            .Where(a => !string.IsNullOrWhiteSpace(a.Asn))
            .Select(a => a.Asn.Trim().ToUpperInvariant())
            .Distinct()
            .ToList();

        progress?.Report($"Загрузка игровых ASN ({asns.Count} шт.) из RIPEstat...");
        int done = 0;
        int totalPrefixes = 0;
        using var gate = new SemaphoreSlim(4);

        var tasks = asns.Select(async asn =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var prefixes = await FetchAsnPrefixesAsync(asn, ct).ConfigureAwait(false);
                if (prefixes.Count > 0)
                {
                    lock (asnCache)
                    {
                        asnCache[asn] = prefixes;
                    }
                    Interlocked.Add(ref totalPrefixes, prefixes.Count);
                }
                else if (asnCache.TryGetValue(asn, out var cached))
                {
                    Interlocked.Add(ref totalPrefixes, cached.Count);
                }
            }
            finally
            {
                gate.Release();
                int cur = Interlocked.Increment(ref done);
                progress?.Report($"Загружено ASN: {cur}/{asns.Count}");
            }
        });

        await Task.WhenAll(tasks).ConfigureAwait(false);
        SaveAsnCache(asnCache);

        settings.LastDatabaseUpdateUtc = DateTime.UtcNow;
        _settingsStore.Save(settings);

        progress?.Report($"Готово: {ruCount} РФ-подсетей, {totalPrefixes} игровых префиксов");
        return (ruCount, totalPrefixes);
    }

    public async Task<CompiledRoutePlan> BuildRoutePlanAsync(
        AppSettings settings,
        PhysicalAdapterInfo? physicalAdapter,
        bool resolveDomains = true,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        var bypassRaw = new List<IpInterval>();
        var forceRaw = new List<IpInterval>();
        int ruCount = 0;
        int gamingCount = 0;
        int domainIpCount = 0;

        // 1. Russian IPv4 ranges (only needed when default traffic goes through VPN)
        if (settings.RoutingMode == RoutingMode.BypassSelected && settings.BypassRussia)
        {
            if (!File.Exists(_ruCachePath))
            {
                await RefreshDatabasesAsync(settings, progress, ct).ConfigureAwait(false);
            }

            if (File.Exists(_ruCachePath))
            {
                foreach (var line in await File.ReadAllLinesAsync(_ruCachePath, ct).ConfigureAwait(false))
                {
                    if (CidrAggregator.TryParseCidr(line, allowPrivate: false, out var iv))
                    {
                        bypassRaw.Add(iv);
                        ruCount++;
                    }
                }
            }
        }

        // 2. Gaming ASNs (only needed when default traffic goes through VPN)
        if (settings.RoutingMode == RoutingMode.BypassSelected && settings.BypassGamingAsns)
        {
            var asnCache = LoadAsnCache();
            bool missingAny = settings.GamingAsns.Any(a => a.Enabled && !asnCache.ContainsKey(a.Asn.Trim().ToUpperInvariant()));
            if (missingAny && asnCache.Count == 0)
            {
                await RefreshDatabasesAsync(settings, progress, ct).ConfigureAwait(false);
                asnCache = LoadAsnCache();
            }

            foreach (var entry in settings.GamingAsns.Where(a => a.Enabled))
            {
                var key = entry.Asn.Trim().ToUpperInvariant();
                if (!asnCache.TryGetValue(key, out var prefixes))
                {
                    continue;
                }

                foreach (var p in prefixes)
                {
                    if (CidrAggregator.TryParseCidr(p, allowPrivate: false, out var iv))
                    {
                        bypassRaw.Add(iv);
                        gamingCount++;
                    }
                }
            }
        }

        // 3. Explicit CIDR rules
        foreach (var rule in settings.CidrRules.Where(r => r.Enabled))
        {
            if (!CidrAggregator.TryParseCidr(rule.Cidr, allowPrivate: true, out var iv))
            {
                continue;
            }

            if (rule.Action == RuleAction.Bypass)
            {
                bypassRaw.Add(iv);
            }
            else
            {
                forceRaw.Add(iv);
            }
        }

        // 4. Corporate private subnets in VpnOnlySelected (whitelist) mode
        if (settings.RoutingMode == RoutingMode.VpnOnlySelected && settings.RouteCorporateSubnetsInWhitelistMode)
        {
            var corpRaw = new List<IpInterval>();
            if (CidrAggregator.TryParseCidr("10.0.0.0/8", true, out var iv10)) corpRaw.Add(iv10);
            if (CidrAggregator.TryParseCidr("172.16.0.0/12", true, out var iv172)) corpRaw.Add(iv172);

            if (physicalAdapter is not null &&
                CidrAggregator.TryParseCidr($"{physicalAdapter.LocalIp}/{physicalAdapter.LocalPrefixLength}", true, out var lanIv))
            {
                corpRaw = CidrAggregator.Subtract(CidrAggregator.Merge(corpRaw), [lanIv]);
            }

            forceRaw.AddRange(corpRaw);
        }

        // 5. Pre-resolve non-wildcard domains (ensures rules work even if LocalDnsProxy port 53 is busy)
        if (resolveDomains)
        {
            var concreteDomains = settings.DomainRules
                .Where(d => d.Enabled &&
                            !string.IsNullOrWhiteSpace(d.Pattern) &&
                            !d.Pattern.Contains('*'))
                .ToList();

            progress?.Report($"Резолв доменов ({concreteDomains.Count} шт.)...");
            using var dnsGate = new SemaphoreSlim(8);
            var resolved = await Task.WhenAll(concreteDomains.Select(async rule =>
            {
                await dnsGate.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    var ips = await ResolveIpv4Async(rule.Pattern, ct).ConfigureAwait(false);
                    return (rule.Action, ips);
                }
                finally
                {
                    dnsGate.Release();
                }
            })).ConfigureAwait(false);

            foreach (var (action, ips) in resolved)
            {
                foreach (var ip in ips)
                {
                    if (!CidrAggregator.TryParseCidr($"{ip}/32", allowPrivate: action == RuleAction.ForceVpn, out var iv))
                    {
                        continue;
                    }

                    if (action == RuleAction.Bypass)
                    {
                        bypassRaw.Add(iv);
                    }
                    else
                    {
                        forceRaw.Add(iv);
                    }
                    domainIpCount++;
                }
            }
        }

        var mergedForce = CidrAggregator.Merge(forceRaw);
        var mergedBypass = CidrAggregator.Subtract(CidrAggregator.Merge(bypassRaw), mergedForce);

        var bypassCidrs = CidrAggregator.ToCidrs(mergedBypass);
        var forceCidrs = CidrAggregator.ToCidrs(mergedForce);

        return new CompiledRoutePlan(
            bypassCidrs,
            forceCidrs,
            new IpIntervalSet(mergedBypass),
            new IpIntervalSet(mergedForce),
            ruCount,
            gamingCount,
            domainIpCount);
    }

    private static async Task<List<string>> FetchAsnPrefixesAsync(string asn, CancellationToken ct)
    {
        var url = $"https://stat.ripe.net/data/announced-prefixes/data.json?resource={Uri.EscapeDataString(asn)}";
        for (int attempt = 1; attempt <= 2; attempt++)
        {
            try
            {
                using var resp = await Http.GetAsync(url, ct).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode)
                {
                    continue;
                }

                await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
                var list = new List<string>();
                if (doc.RootElement.TryGetProperty("data", out var data) &&
                    data.TryGetProperty("prefixes", out var prefixes))
                {
                    foreach (var p in prefixes.EnumerateArray())
                    {
                        if (p.TryGetProperty("prefix", out var prefixProp))
                        {
                            var val = prefixProp.GetString();
                            if (!string.IsNullOrEmpty(val) && !val.Contains(':'))
                            {
                                list.Add(val);
                            }
                        }
                    }
                }
                return list;
            }
            catch
            {
                if (attempt == 1)
                {
                    await Task.Delay(400, ct).ConfigureAwait(false);
                }
            }
        }
        return [];
    }

    private Dictionary<string, List<string>> LoadAsnCache()
    {
        try
        {
            if (!File.Exists(_asnCachePath))
            {
                return new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            }
            var json = File.ReadAllText(_asnCachePath);
            var map = JsonSerializer.Deserialize<Dictionary<string, List<string>>>(json);
            return map is null
                ? new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, List<string>>(map, StringComparer.OrdinalIgnoreCase);
        }
        catch
        {
            return new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        }
    }

    private void SaveAsnCache(Dictionary<string, List<string>> cache)
    {
        try
        {
            Directory.CreateDirectory(_settingsStore.CacheDirectory);
            var json = JsonSerializer.Serialize(cache, new JsonSerializerOptions { WriteIndented = true });
            var tmp = _asnCachePath + ".tmp";
            File.WriteAllText(tmp, json);
            File.Move(tmp, _asnCachePath, overwrite: true);
        }
        catch
        {
            // Non-fatal
        }
    }

    private static async Task<List<IPAddress>> ResolveIpv4Async(string domain, CancellationToken ct)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(3));
        try
        {
            var addrs = await Dns.GetHostAddressesAsync(DomainMatcher.NormalizeDomain(domain), timeoutCts.Token).ConfigureAwait(false);
            return addrs.Where(a => a.AddressFamily == AddressFamily.InterNetwork).ToList();
        }
        catch
        {
            return [];
        }
    }
}
