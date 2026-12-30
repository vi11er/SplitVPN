using System.Net;
using System.Runtime.InteropServices;
using SplitVPN.Core.Networking;
using Xunit;

namespace SplitVPN.Tests;

public sealed class WinIpRouteManagerLayoutTests
{
    [Fact]
    public void MibIpForwardRow2_HasExactWindowsSizeAndOffsets()
    {
        Assert.Equal(28, Marshal.SizeOf<WinIpRouteManager.SOCKADDR_INET>());
        Assert.Equal(104, Marshal.SizeOf<WinIpRouteManager.MIB_IPFORWARD_ROW2>());
        Assert.Equal(0, Marshal.OffsetOf<WinIpRouteManager.MIB_IPFORWARD_ROW2>("InterfaceLuid").ToInt32());
        Assert.Equal(8, Marshal.OffsetOf<WinIpRouteManager.MIB_IPFORWARD_ROW2>("InterfaceIndex").ToInt32());
        Assert.Equal(12, Marshal.OffsetOf<WinIpRouteManager.MIB_IPFORWARD_ROW2>("DestinationPrefixAddress").ToInt32());
        Assert.Equal(40, Marshal.OffsetOf<WinIpRouteManager.MIB_IPFORWARD_ROW2>("DestinationPrefixLength").ToInt32());
        Assert.Equal(44, Marshal.OffsetOf<WinIpRouteManager.MIB_IPFORWARD_ROW2>("NextHop").ToInt32());
        Assert.Equal(84, Marshal.OffsetOf<WinIpRouteManager.MIB_IPFORWARD_ROW2>("Metric").ToInt32());
        Assert.Equal(88, Marshal.OffsetOf<WinIpRouteManager.MIB_IPFORWARD_ROW2>("Protocol").ToInt32());
        Assert.Equal(100, Marshal.OffsetOf<WinIpRouteManager.MIB_IPFORWARD_ROW2>("Origin").ToInt32());
    }

    [Fact]
    public void GetIpv4Routes_ReadsLiveWindowsRoutingTable()
    {
        var routes = WinIpRouteManager.GetIpv4Routes();
        Assert.NotEmpty(routes);
        Assert.Contains(routes, r => r.PrefixLength == 0 && !r.NextHopIp.Equals(IPAddress.Any));
    }

    [Fact]
    public void DetectPhysicalAdapter_FindsLiveGateway()
    {
        var adapter = NetworkAdapterDetector.DetectPhysicalAdapter();
        Assert.NotNull(adapter);
        Assert.True(adapter.InterfaceIndex > 0);
        Assert.True(IPAddress.TryParse(adapter.GatewayIp, out _));
        Assert.False(string.IsNullOrWhiteSpace(adapter.InterfaceName));
    }
}
