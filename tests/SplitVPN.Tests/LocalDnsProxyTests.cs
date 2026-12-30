using System.Net;
using System.Net.Sockets;
using SplitVPN.Core.Models;
using SplitVPN.Core.Networking;
using Xunit;

namespace SplitVPN.Tests;

public sealed class LocalDnsProxyTests
{
    [Fact]
    public async Task LocalDnsProxy_ForwardsAQuery_AndSuppressesAaaaForVpnDomain()
    {
        using var mockUpstream = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var upstreamEp = (IPEndPoint)mockUpstream.Client.LocalEndPoint!;
        using var upstreamCts = new CancellationTokenSource();
        int upstreamAaaaHits = 0;

        var upstreamTask = Task.Run(async () =>
        {
            try
            {
                while (!upstreamCts.IsCancellationRequested)
                {
                    var req = await mockUpstream.ReceiveAsync(upstreamCts.Token);
                    if (!DnsPacketCodec.TryParseQuery(req.Buffer, out _, out _, out var qtype))
                    {
                        continue;
                    }

                    if (qtype == DnsPacketCodec.TypeAAAA)
                    {
                        Interlocked.Increment(ref upstreamAaaaHits);
                    }

                    var resp = req.Buffer.ToList();
                    resp[2] = 0x81; // QR=1, RD=1
                    resp[3] = 0x80; // RA=1, RCODE=0
                    if (qtype == DnsPacketCodec.TypeA)
                    {
                        resp[7] = 0x01; // ANCOUNT=1
                        resp.AddRange([0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 1, 1, 1]);
                    }
                    var payload = resp.ToArray();
                    await mockUpstream.SendAsync(payload, payload.Length, req.RemoteEndPoint);
                }
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
        });

        var settings = new AppSettings
        {
            RoutingMode = RoutingMode.BypassSelected,
            SuppressIpv6Leak = true,
            DomainRules = []
        };

        var routeManager = new WinIpRouteManager(Path.Combine(Path.GetTempPath(), "SplitVPN_DnsTest_" + Guid.NewGuid().ToString("N")));
        using var proxy = new LocalDnsProxy(routeManager, _ => { }, _ => { });
        Assert.True(proxy.StartForTesting(settings, upstreamEp, listenPort: 0, out int proxyPort));

        using var client = new UdpClient();
        client.Client.ReceiveTimeout = 2000;
        var proxyEp = new IPEndPoint(IPAddress.Loopback, proxyPort);

        try
        {
            // 1. A query is forwarded to upstream and returns 1.1.1.1
            var aQuery = DnsPacketCodec.BuildAQuery("cloudflare.com", 0x5153);
            await client.SendAsync(aQuery, aQuery.Length, proxyEp);
            var aResp = (await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(2))).Buffer;
            Assert.Equal(0x51, aResp[0]);
            Assert.Equal(0x53, aResp[1]);
            var ips = DnsPacketCodec.ExtractIpv4Answers(aResp);
            Assert.Single(ips);
            Assert.Equal(IPAddress.Parse("1.1.1.1"), ips[0]);

            // 2. AAAA query for VPN-routed domain gets empty NOERROR without hitting upstream
            var aaaaQuery = DnsPacketCodec.BuildAQuery("discord.com", 0x5254);
            // Switch QTYPE from A (0x0001) to AAAA (0x001C)
            aaaaQuery[^3] = 0x1C;
            await client.SendAsync(aaaaQuery, aaaaQuery.Length, proxyEp);
            var aaaaResp = (await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(2))).Buffer;
            Assert.Equal(0x52, aaaaResp[0]);
            Assert.Equal(0x54, aaaaResp[1]);
            Assert.Equal(0x80, aaaaResp[2] & 0x80); // QR=1
            Assert.Equal(0, aaaaResp[3] & 0x0F);    // RCODE=NOERROR
            Assert.Equal(0, aaaaResp[7]);           // ANCOUNT=0
            Assert.Equal(0, upstreamAaaaHits);
        }
        finally
        {
            proxy.Stop();
            upstreamCts.Cancel();
            mockUpstream.Close();
            await upstreamTask;
        }
    }
}
