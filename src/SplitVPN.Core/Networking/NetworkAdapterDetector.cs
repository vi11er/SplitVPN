using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace SplitVPN.Core.Networking;

public sealed record PhysicalAdapterInfo(
    uint InterfaceIndex,
    ulong InterfaceLuid,
    string InterfaceName,
    string GatewayIp,
    string LocalIp,
    int LocalPrefixLength);

public sealed record VpnAdapterInfo(
    uint InterfaceIndex,
    ulong InterfaceLuid,
    string InterfaceName,
    string TunnelIp);

public static class NetworkAdapterDetector
{
    private static readonly string[] VirtualKeywords =
    [
        "openvpn", "wintun", "tap-windows", "dco", "radmin", "hamachi", "zerotier", "tailscale",
        "wireguard", "tun", "vpn", "hyper-v", "vethernet", "vmware", "virtualbox", "loopback"
    ];

    public static PhysicalAdapterInfo? DetectPhysicalAdapter()
    {
        var routes = WinIpRouteManager.GetIpv4Routes();
        var defaultRoutes = routes
            .Where(r => r.PrefixLength == 0 && !r.NextHopIp.Equals(IPAddress.Any))
            .OrderBy(r => r.Metric)
            .ToList();

        var interfaces = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                        n.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                        n.NetworkInterfaceType != NetworkInterfaceType.Tunnel)
            .ToList();

        // Build lookup by IPv4 InterfaceIndex
        var byIndex = new Dictionary<uint, (NetworkInterface Ni, IPInterfaceProperties Props, UnicastIPAddressInformation Addr)>();
        foreach (var ni in interfaces)
        {
            if (IsVirtualAdapter(ni))
            {
                continue;
            }

            try
            {
                var props = ni.GetIPProperties();
                var v4Props = props.GetIPv4Properties();
                var addr = props.UnicastAddresses.FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork);
                if (v4Props is not null && addr is not null)
                {
                    byIndex[(uint)v4Props.Index] = (ni, props, addr);
                }
            }
            catch
            {
                // Skip unreadable adapter
            }
        }

        // Choose default route belonging to a real physical adapter with lowest combined metric
        PhysicalAdapterInfo? best = null;
        long bestEffectiveMetric = long.MaxValue;

        foreach (var dr in defaultRoutes)
        {
            if (!byIndex.TryGetValue(dr.InterfaceIndex, out var entry))
            {
                continue;
            }

            int ifaceMetric = 0;
            try
            {
                ifaceMetric = entry.Props.GetIPv4Properties().Index > 0 ? 0 : 0;
            }
            catch { }

            long effective = (long)dr.Metric + ifaceMetric;
            if (effective < bestEffectiveMetric)
            {
                bestEffectiveMetric = effective;
                best = new PhysicalAdapterInfo(
                    dr.InterfaceIndex,
                    dr.InterfaceLuid,
                    entry.Ni.Name,
                    dr.NextHopIp.ToString(),
                    entry.Addr.Address.ToString(),
                    entry.Addr.PrefixLength);
            }
        }

        if (best is not null)
        {
            return best;
        }

        // Fallback: pick first physical adapter that has a gateway address
        foreach (var (idx, entry) in byIndex)
        {
            var gw = entry.Props.GatewayAddresses.FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any));
            if (gw is null)
            {
                continue;
            }

            var matchRoute = routes.FirstOrDefault(r => r.InterfaceIndex == idx);
            return new PhysicalAdapterInfo(
                idx,
                matchRoute?.InterfaceLuid ?? 0,
                entry.Ni.Name,
                gw.Address.ToString(),
                entry.Addr.Address.ToString(),
                entry.Addr.PrefixLength);
        }

        return null;
    }

    public static VpnAdapterInfo? DetectVpnAdapterByTunnelIp(string tunnelIp)
    {
        if (!IPAddress.TryParse(tunnelIp, out var targetIp))
        {
            return null;
        }

        var routes = WinIpRouteManager.GetIpv4Routes();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            try
            {
                var props = ni.GetIPProperties();
                var addr = props.UnicastAddresses.FirstOrDefault(a => a.Address.Equals(targetIp));
                if (addr is null)
                {
                    continue;
                }

                var v4Props = props.GetIPv4Properties();
                uint idx = (uint)v4Props.Index;
                var luid = routes.FirstOrDefault(r => r.InterfaceIndex == idx)?.InterfaceLuid ?? 0;
                return new VpnAdapterInfo(idx, luid, ni.Name, tunnelIp);
            }
            catch
            {
                // Skip
            }
        }

        return null;
    }

    public static string? DetectOpenVpnExecutable(string? configuredPath = null)
    {
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(configuredPath))
        {
            candidates.Add(configuredPath);
        }

        var baseDir = AppContext.BaseDirectory;
        candidates.Add(Path.Combine(baseDir, "openvpn", "openvpn.exe"));
        candidates.Add(Path.Combine(baseDir, "openvpn.exe"));
        candidates.Add(@"C:\Program Files\OpenVPN\bin\openvpn.exe");
        candidates.Add(@"C:\Program Files (x86)\OpenVPN\bin\openvpn.exe");

        return candidates.FirstOrDefault(File.Exists);
    }

    public static List<string> DiscoverOpenVpnGuiProfiles()
    {
        var result = new List<string>();
        var roots = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "OpenVPN", "config"),
            @"C:\Program Files\OpenVPN\config"
        };

        foreach (var root in roots)
        {
            if (!Directory.Exists(root))
            {
                continue;
            }

            try
            {
                result.AddRange(Directory.EnumerateFiles(root, "*.ovpn", SearchOption.AllDirectories));
            }
            catch
            {
                // Ignore inaccessible dirs
            }
        }

        return result.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(p => p).ToList();
    }

    public static List<string> DetectActiveFullTunnelVpnAdapters()
    {
        string[] ignoredKeywords = ["radmin", "hyper-v", "vethernet", "vmware", "virtualbox"];

        var routes = WinIpRouteManager.GetIpv4Routes();
        var fullTunnelIndexes = routes
            .Where(r => r.PrefixLength <= 1 && r.Metric < 1000)
            .Select(r => r.InterfaceIndex)
            .ToHashSet();

        if (fullTunnelIndexes.Count == 0)
        {
            return [];
        }

        var result = new List<string>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up ||
                ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                !IsVirtualAdapter(ni))
            {
                continue;
            }

            var nameLower = ni.Name.ToLowerInvariant();
            var descLower = ni.Description.ToLowerInvariant();
            if (ignoredKeywords.Any(kw => nameLower.Contains(kw) || descLower.Contains(kw)))
            {
                continue;
            }

            try
            {
                var v4Props = ni.GetIPProperties().GetIPv4Properties();
                if (v4Props is not null && fullTunnelIndexes.Contains((uint)v4Props.Index))
                {
                    result.Add(ni.Name);
                }
            }
            catch
            {
                // Skip unreadable adapter
            }
        }

        return result.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(n => n).ToList();
    }

    private static bool IsVirtualAdapter(NetworkInterface ni)
    {
        var name = ni.Name.ToLowerInvariant();
        var desc = ni.Description.ToLowerInvariant();
        foreach (var kw in VirtualKeywords)
        {
            if (name.Contains(kw) || desc.Contains(kw))
            {
                return true;
            }
        }
        return false;
    }
}
