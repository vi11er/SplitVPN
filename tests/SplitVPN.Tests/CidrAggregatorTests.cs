using System.Net;
using SplitVPN.Core.Networking;
using Xunit;

namespace SplitVPN.Tests;

public sealed class CidrAggregatorTests
{
    [Fact]
    public void Merge_And_ToCidrs_CombinesAdjacentSubnets()
    {
        Assert.True(CidrAggregator.TryParseCidr("185.10.0.0/24", false, out var a));
        Assert.True(CidrAggregator.TryParseCidr("185.10.1.0/24", false, out var b));

        var merged = CidrAggregator.Merge([b, a]);
        var cidrs = CidrAggregator.ToCidrs(merged);

        Assert.Single(cidrs);
        Assert.Equal("185.10.0.0/23", cidrs[0].ToString());
    }

    [Fact]
    public void Subtract_CarvesHoleOutOfSupernet()
    {
        Assert.True(CidrAggregator.TryParseCidr("213.59.128.0/17", false, out var baseRange));
        Assert.True(CidrAggregator.TryParseCidr("213.59.254.7/32", false, out var hole));

        var result = CidrAggregator.Subtract([baseRange], [hole]);
        var set = new IpIntervalSet(result);

        Assert.True(set.Contains(IPAddress.Parse("213.59.254.6")));
        Assert.False(set.Contains(IPAddress.Parse("213.59.254.7")));
        Assert.True(set.Contains(IPAddress.Parse("213.59.254.8")));
    }

    [Fact]
    public void TryParseCidr_RejectsPrivateAndBroadPrefixes()
    {
        Assert.False(CidrAggregator.TryParseCidr("0.0.0.0/0", true, out _));
        Assert.False(CidrAggregator.TryParseCidr("0.0.0.0/1", true, out _));
        Assert.False(CidrAggregator.TryParseCidr("10.0.0.0/8", false, out _));
        Assert.False(CidrAggregator.TryParseCidr("192.168.1.0/24", false, out _));
        Assert.False(CidrAggregator.TryParseCidr("127.0.0.1/32", false, out _));
        Assert.True(CidrAggregator.TryParseCidr("10.0.0.0/8", true, out _));
    }
}
