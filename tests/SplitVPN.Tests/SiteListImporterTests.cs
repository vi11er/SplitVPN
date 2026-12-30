using SplitVPN.Core.Models;
using SplitVPN.Core.Networking;
using Xunit;

namespace SplitVPN.Tests;

public sealed class SiteListImporterTests
{
    [Fact]
    public void ParseText_HandlesUserListFile_WithZeroInvalidAndZeroPrivateLeaks()
    {
        var path = @"D:\Hub\Documents\Orca projects\Project\SplitVPN\lists\ru-exclusions.txt";
        Assert.True(File.Exists(path));

        var raw = File.ReadAllText(path);
        var res = SiteListImporter.ParseText(raw, RuleAction.Bypass);

        Assert.True(res.Domains.Count > 500);
        Assert.Equal(0, res.SkippedInvalid);
        Assert.Equal(0, res.SkippedLocalOrPrivate);
        Assert.Empty(res.Cidrs);

        var patterns = res.Domains.Select(d => d.Pattern).ToHashSet(StringComparer.OrdinalIgnoreCase);
        Assert.Contains("*.ru", patterns);
        Assert.Contains("*.xn--p1ai", patterns);
        Assert.Contains("*.su", patterns);
        Assert.Contains("vk.com", patterns);
        Assert.Contains("yandex.com", patterns);
        Assert.Contains("authenticate.riotgames.com", patterns);
        Assert.Contains("web.whatsapp.com", patterns);
        Assert.Contains("dexterfan.me", patterns);
    }

    [Fact]
    public void ParseText_CommaSeparated_DeduplicatesAndSkipsLoopbackAndRfc1918()
    {
        var raw = "ru, .ru, .рф, .xn--p1ai, localhost, 127.0.0.1, localhost, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, .ok.me, www.ok.me, vk.com, vk.com";
        var res = SiteListImporter.ParseText(raw, RuleAction.Bypass);

        var patterns = res.Domains.Select(d => d.Pattern).ToList();
        Assert.Contains("*.ru", patterns);
        Assert.Contains("*.xn--p1ai", patterns);
        Assert.Contains("*.ok.me", patterns);
        Assert.Contains("vk.com", patterns);
        Assert.DoesNotContain("www.ok.me", patterns);
        Assert.Equal(4, patterns.Count);
        Assert.Empty(res.Cidrs);
        Assert.Equal(7, res.SkippedLocalOrPrivate);
        Assert.True(res.SkippedDuplicates >= 4);
    }
}
