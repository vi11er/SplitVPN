using System.Net;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace SplitVPN.Core.Networking;

public sealed record RouteSpec(
    ulong InterfaceLuid,
    uint InterfaceIndex,
    string DestinationIp,
    byte PrefixLength,
    string NextHopIp,
    uint Metric = 5);

public sealed record Ipv4RouteInfo(
    ulong InterfaceLuid,
    uint InterfaceIndex,
    uint DestinationHostOrder,
    byte PrefixLength,
    IPAddress DestinationIp,
    IPAddress NextHopIp,
    uint Metric,
    int Protocol);

public sealed class WinIpRouteManager
{
    private const ushort AfInet = 2;
    private const int MibIpProtoNetMgmt = 3;
    private const int ErrorObjectAlreadyExists = 5010;
    private const int ErrorNotFound = 1168;
    private const uint InfiniteLifetime = 0xFFFFFFFF;

    private readonly string _activeRoutesPath;
    private readonly object _lock = new();
    private readonly HashSet<RouteSpec> _managedRoutes = new();

    public WinIpRouteManager(string? dataDirectory = null)
    {
        var dir = dataDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "SplitVPN");
        _activeRoutesPath = Path.Combine(dir, "active-routes.json");
    }

    public int ManagedRouteCount
    {
        get
        {
            lock (_lock)
            {
                return _managedRoutes.Count;
            }
        }
    }

    [StructLayout(LayoutKind.Explicit, Size = 28)]
    public struct SOCKADDR_INET
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(4)] public uint IPv4Addr; // network byte order
    }

    [StructLayout(LayoutKind.Explicit, Size = 104)]
    public struct MIB_IPFORWARD_ROW2
    {
        [FieldOffset(0)] public ulong InterfaceLuid;
        [FieldOffset(8)] public uint InterfaceIndex;
        [FieldOffset(12)] public SOCKADDR_INET DestinationPrefixAddress;
        [FieldOffset(40)] public byte DestinationPrefixLength;
        [FieldOffset(44)] public SOCKADDR_INET NextHop;
        [FieldOffset(72)] public byte SitePrefixLength;
        [FieldOffset(76)] public uint ValidLifetime;
        [FieldOffset(80)] public uint PreferredLifetime;
        [FieldOffset(84)] public uint Metric;
        [FieldOffset(88)] public int Protocol;
        [FieldOffset(92)] public byte Loopback;
        [FieldOffset(93)] public byte AutoconfigureAddress;
        [FieldOffset(94)] public byte Publish;
        [FieldOffset(95)] public byte Immortal;
        [FieldOffset(96)] public uint Age;
        [FieldOffset(100)] public int Origin;
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern void InitializeIpForwardEntry(ref MIB_IPFORWARD_ROW2 row);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int CreateIpForwardEntry2(ref MIB_IPFORWARD_ROW2 row);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int DeleteIpForwardEntry2(ref MIB_IPFORWARD_ROW2 row);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int GetIpForwardTable2(ushort family, out IntPtr table);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern void FreeMibTable(IntPtr memory);

    public static List<Ipv4RouteInfo> GetIpv4Routes()
    {
        var result = new List<Ipv4RouteInfo>();
        int status = GetIpForwardTable2(AfInet, out IntPtr tablePtr);
        if (status != 0 || tablePtr == IntPtr.Zero)
        {
            return result;
        }

        try
        {
            int numEntries = Marshal.ReadInt32(tablePtr);
            int rowSize = Marshal.SizeOf<MIB_IPFORWARD_ROW2>();
            // MIB_IPFORWARD_TABLE2 header: ULONG NumEntries (4 bytes) + 4 bytes padding before 8-byte aligned Table[0]
            IntPtr rowPtr = IntPtr.Add(tablePtr, 8);

            for (int i = 0; i < numEntries; i++)
            {
                var row = Marshal.PtrToStructure<MIB_IPFORWARD_ROW2>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);

                if (row.DestinationPrefixAddress.Family != AfInet)
                {
                    continue;
                }

                var destIp = new IPAddress(row.DestinationPrefixAddress.IPv4Addr);
                var nextHopIp = row.NextHop.Family == AfInet
                    ? new IPAddress(row.NextHop.IPv4Addr)
                    : IPAddress.Any;

                if (CidrAggregator.TryToHostOrderUInt32(destIp, out var destHost))
                {
                    result.Add(new Ipv4RouteInfo(
                        row.InterfaceLuid,
                        row.InterfaceIndex,
                        destHost,
                        row.DestinationPrefixLength,
                        destIp,
                        nextHopIp,
                        row.Metric,
                        row.Protocol));
                }
            }
        }
        finally
        {
            FreeMibTable(tablePtr);
        }

        return result;
    }

    public static Ipv4RouteInfo? FindBestRoute(IReadOnlyList<Ipv4RouteInfo> routes, IPAddress destinationIp)
    {
        if (!CidrAggregator.TryToHostOrderUInt32(destinationIp, out var target))
        {
            return null;
        }

        Ipv4RouteInfo? best = null;
        foreach (var r in routes)
        {
            uint mask = r.PrefixLength == 0 ? 0u : unchecked(0xFFFFFFFFu << (32 - r.PrefixLength));
            if ((target & mask) != r.DestinationHostOrder)
            {
                continue;
            }

            if (best is null ||
                r.PrefixLength > best.PrefixLength ||
                (r.PrefixLength == best.PrefixLength && r.Metric < best.Metric))
            {
                best = r;
            }
        }

        return best;
    }

    public (int Added, int Skipped, int Failed, int LastError) AddRoutesBatch(IEnumerable<RouteSpec> specs)
    {
        int added = 0, skipped = 0, failed = 0, lastError = 0;
        var list = specs.ToList();

        lock (_lock)
        {
            foreach (var spec in list)
            {
                if (_managedRoutes.Contains(spec))
                {
                    skipped++;
                    continue;
                }

                int err = AddRouteNative(spec);
                if (err == 0)
                {
                    _managedRoutes.Add(spec);
                    added++;
                }
                else if (err == ErrorObjectAlreadyExists)
                {
                    _managedRoutes.Add(spec);
                    skipped++;
                }
                else
                {
                    failed++;
                    lastError = err;
                }
            }

            PersistManagedRoutesUnsafe();
        }

        return (added, skipped, failed, lastError);
    }

    public bool AddSingleRoute(RouteSpec spec)
    {
        lock (_lock)
        {
            if (_managedRoutes.Contains(spec))
            {
                return false;
            }

            int err = AddRouteNative(spec);
            if (err == 0 || err == ErrorObjectAlreadyExists)
            {
                _managedRoutes.Add(spec);
                if (_managedRoutes.Count % 25 == 0)
                {
                    PersistManagedRoutesUnsafe();
                }
                return err == 0;
            }

            return false;
        }
    }

    public int RemoveAllManagedRoutes()
    {
        int removed = 0;
        lock (_lock)
        {
            foreach (var spec in _managedRoutes.ToList())
            {
                int err = DeleteRouteNative(spec);
                if (err == 0 || err == ErrorNotFound)
                {
                    removed++;
                }
            }

            _managedRoutes.Clear();
            DeletePersistedFileUnsafe();
        }

        return removed;
    }

    public int CleanupStaleRoutes()
    {
        int removed = 0;
        lock (_lock)
        {
            var stale = LoadPersistedRoutesUnsafe();
            foreach (var spec in stale)
            {
                int err = DeleteRouteNative(spec);
                if (err == 0)
                {
                    removed++;
                }
            }

            _managedRoutes.Clear();
            DeletePersistedFileUnsafe();
        }

        return removed;
    }

    public void FlushPersistedState()
    {
        lock (_lock)
        {
            PersistManagedRoutesUnsafe();
        }
    }

    private static MIB_IPFORWARD_ROW2 BuildRow(RouteSpec spec)
    {
        InitializeIpForwardEntry(ref rowDummy);
        var row = rowDummy;
        row.InterfaceLuid = spec.InterfaceLuid;
        row.InterfaceIndex = spec.InterfaceIndex;
        row.DestinationPrefixAddress = ToSockAddrInet(spec.DestinationIp);
        row.DestinationPrefixLength = spec.PrefixLength;
        row.NextHop = ToSockAddrInet(spec.NextHopIp);
        row.ValidLifetime = InfiniteLifetime;
        row.PreferredLifetime = InfiniteLifetime;
        row.Metric = spec.Metric;
        row.Protocol = MibIpProtoNetMgmt;
        row.Immortal = 0;
        return row;
    }

    [ThreadStatic]
    private static MIB_IPFORWARD_ROW2 rowDummy;

    private static SOCKADDR_INET ToSockAddrInet(string ipText)
    {
        var ip = IPAddress.Parse(ipText);
        Span<byte> b = stackalloc byte[4];
        ip.TryWriteBytes(b, out _);
        // Raw network byte order uint for IPAddress(uint) / Win32 IN_ADDR
        uint raw = BitConverter.ToUInt32(b);
        return new SOCKADDR_INET
        {
            Family = AfInet,
            IPv4Addr = raw
        };
    }

    private static int AddRouteNative(RouteSpec spec)
    {
        var row = BuildRow(spec);
        return CreateIpForwardEntry2(ref row);
    }

    private static int DeleteRouteNative(RouteSpec spec)
    {
        var row = BuildRow(spec);
        return DeleteIpForwardEntry2(ref row);
    }

    private void PersistManagedRoutesUnsafe()
    {
        try
        {
            var dir = Path.GetDirectoryName(_activeRoutesPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            if (_managedRoutes.Count == 0)
            {
                DeletePersistedFileUnsafe();
                return;
            }

            var json = JsonSerializer.Serialize(_managedRoutes.ToList());
            var tmp = _activeRoutesPath + ".tmp";
            File.WriteAllText(tmp, json);
            File.Move(tmp, _activeRoutesPath, overwrite: true);
        }
        catch
        {
            // Non-fatal persistence failure
        }
    }

    private List<RouteSpec> LoadPersistedRoutesUnsafe()
    {
        try
        {
            if (!File.Exists(_activeRoutesPath))
            {
                return [];
            }

            var json = File.ReadAllText(_activeRoutesPath);
            return JsonSerializer.Deserialize<List<RouteSpec>>(json) ?? [];
        }
        catch
        {
            return [];
        }
    }

    private void DeletePersistedFileUnsafe()
    {
        try
        {
            if (File.Exists(_activeRoutesPath))
            {
                File.Delete(_activeRoutesPath);
            }
        }
        catch
        {
            // Ignore cleanup failure
        }
    }
}
