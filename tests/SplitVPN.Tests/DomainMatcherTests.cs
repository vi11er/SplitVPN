using SplitVPN.Core.Models;
using SplitVPN.Core.Networking;
using Xunit;

namespace SplitVPN.Tests;

public sealed class DomainMatcherTests
{
    [Fact]
    public void SuffixMatching_HandlesDomainsWildcardsIdnAndForceOverride()
    {
        var settings = new AppSettings
        {
            DomainRules =
            [
                new() { Pattern = "*.ru", Action = RuleAction.Bypass, Enabled = true },
                new() { Pattern = "*.xn--p1ai", Action = RuleAction.Bypass, Enabled = true },
                new() { Pattern = "vk.com", Action = RuleAction.Bypass, Enabled = true },
                new() { Pattern = "animego.*", Action = RuleAction.Bypass, Enabled = true },
                new() { Pattern = "vpn-only.example.ru", Action = RuleAction.ForceVpn, Enabled = true }
            ]
        };

        var matcher = new DomainMatcher(settings);

        var ru = matcher.Match("www.sberbank.ru.");
        Assert.NotNull(ru);
        Assert.Equal(RuleAction.Bypass, ru.Action);

        var rfUnicode = matcher.Match("госуслуги.рф");
        Assert.NotNull(rfUnicode);
        Assert.Equal(RuleAction.Bypass, rfUnicode.Action);

        var rfPunycode = matcher.Match("сайт.xn--p1ai");
        Assert.NotNull(rfPunycode);
        Assert.Equal(RuleAction.Bypass, rfPunycode.Action);

        Assert.NotNull(matcher.Match("vk.com"));
        Assert.NotNull(matcher.Match("api.vk.com"));
        Assert.Null(matcher.Match("evilvk.com"));

        var forced = matcher.Match("sub.vpn-only.example.ru");
        Assert.NotNull(forced);
        Assert.Equal(RuleAction.ForceVpn, forced.Action);

        var anime = matcher.Match("animego.org");
        Assert.NotNull(anime);
        Assert.Equal(RuleAction.Bypass, anime.Action);

        Assert.Null(matcher.Match("discord.com"));
    }

    [Fact]
    public void DisabledRule_IsIgnored()
    {
        var settings = new AppSettings
        {
            DomainRules =
            [
                new() { Pattern = "example.ru", Action = RuleAction.Bypass, Enabled = false },
                new() { Pattern = "animego.me", Action = RuleAction.Bypass, Enabled = false }
            ]
        };

        var matcher = new DomainMatcher(settings);
        Assert.Null(matcher.Match("example.ru"));
        Assert.Null(matcher.Match("animego.me"));
    }
}
