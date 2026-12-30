using SplitVPN.Core.Models;
using SplitVPN.Core.Networking;
using Xunit;

namespace SplitVPN.Tests;

public sealed class OpenVpnConfigRewriterTests
{
    [Fact]
    public void PrepareRuntimeConfig_InjectsManagementAndStripsBulkRoutes()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "SplitVPN_Test_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var src = Path.Combine(tempDir, "sample.ovpn");
            var lines = new List<string>
            {
                "client",
                "dev tun",
                "auth-user-pass",
                "block-outside-dns",
                "route-method ipapi",
                "remote vpn.example.com 1194 udp"
            };
            for (int i = 0; i < 60; i++)
            {
                lines.Add($"route 195.10.{i}.0 255.255.255.0 net_gateway");
            }
            lines.Add("<ca>");
            lines.Add("DUMMY-CA");
            lines.Add("</ca>");
            File.WriteAllLines(src, lines);

            var res = OpenVpnConfigRewriter.PrepareRuntimeConfig(src, "prof1", 49155, RoutingMode.VpnOnlySelected, tempDir);
            var outText = File.ReadAllText(res.RuntimeConfigPath);

            Assert.True(res.RequiresAuthPrompt);
            Assert.Equal(60, res.StrippedBulkRouteCount);
            Assert.Contains("management 127.0.0.1 49155", outText);
            Assert.Contains("management-query-passwords", outText);
            Assert.Contains("pull-filter ignore \"redirect-gateway\"", outText);
            Assert.Contains("pull-filter ignore \"block-outside-dns\"", outText);
            Assert.DoesNotContain("\nblock-outside-dns", outText);
            Assert.DoesNotContain("route-method ipapi", outText);
            Assert.DoesNotContain("route 195.10.0.0", outText);
            Assert.Contains("<ca>", outText);

            var bypassRes = OpenVpnConfigRewriter.PrepareRuntimeConfig(src, "prof2", 49156, RoutingMode.BypassSelected, tempDir);
            var bypassText = File.ReadAllText(bypassRes.RuntimeConfigPath);
            Assert.Contains("block-outside-dns", bypassText);
            Assert.DoesNotContain("pull-filter ignore \"redirect-gateway\"", bypassText);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public void PrepareRuntimeConfig_StripBlockOutsideDnsInBypassMode_PreservesRedirectGateway()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "SplitVPN_Test_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var src = Path.Combine(tempDir, "sample.ovpn");
            File.WriteAllLines(src,
            [
                "client",
                "dev tun",
                "ignore-unknown-option block-outside-dns",
                "block-outside-dns",
                "setenv opt block-outside-dns",
                "remote vpn.example.com 1194 udp",
                "<ca>",
                "DUMMY-CA",
                "</ca>"
            ]);

            var stripped = OpenVpnConfigRewriter.PrepareRuntimeConfig(
                src,
                "prof-stripped",
                49160,
                RoutingMode.BypassSelected,
                tempDir,
                stripBlockOutsideDns: true);
            var strippedText = File.ReadAllText(stripped.RuntimeConfigPath);

            Assert.DoesNotContain("ignore-unknown-option block-outside-dns", strippedText);
            Assert.DoesNotContain("setenv opt block-outside-dns", strippedText);
            Assert.DoesNotContain("\nblock-outside-dns", strippedText);
            Assert.Contains("pull-filter ignore \"block-outside-dns\"", strippedText);
            Assert.DoesNotContain("pull-filter ignore \"redirect-gateway\"", strippedText);

            var kept = OpenVpnConfigRewriter.PrepareRuntimeConfig(
                src,
                "prof-kept",
                49161,
                RoutingMode.BypassSelected,
                tempDir,
                stripBlockOutsideDns: false);
            var keptText = File.ReadAllText(kept.RuntimeConfigPath);

            Assert.Contains("ignore-unknown-option block-outside-dns", keptText);
            Assert.Contains("setenv opt block-outside-dns", keptText);
            Assert.Contains("\r\nblock-outside-dns\r\n", keptText);
            Assert.DoesNotContain("pull-filter ignore \"block-outside-dns\"", keptText);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }
}
