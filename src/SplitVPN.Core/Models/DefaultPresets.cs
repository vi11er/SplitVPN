using SplitVPN.Core.Networking;

namespace SplitVPN.Core.Models;

public static class DefaultPresets
{
    public const string CategoryRussia = "Россия";
    public const string CategoryAnime = "Аниме";
    public const string CategoryGaming = "Игры";
    public const string CategoryCustom = "Список";

    public static List<AsnEntry> CreateDefaultGamingAsns() =>
    [
        new() { Asn = "AS32590", Name = "Valve / Steam (CS2, Dota 2, CDN)", Enabled = true },
        new() { Asn = "AS6507", Name = "Riot Games (Valorant, LoL, TFT)", Enabled = true },
        new() { Asn = "AS57976", Name = "Blizzard / Battle.net (WoW, OW2, Diablo)", Enabled = true },
        new() { Asn = "AS22220", Name = "Electronic Arts (EA Core)", Enabled = true },
        new() { Asn = "AS393349", Name = "Electronic Arts (Santa Clara / Apex / FC)", Enabled = true },
        new() { Asn = "AS49078", Name = "Ubisoft Entertainment", Enabled = true },
        new() { Asn = "AS49544", Name = "i3D.net (игровой хостинг EA / Ubisoft / Rockstar)", Enabled = true },
        new() { Asn = "AS203663", Name = "Wargaming Group Limited", Enabled = true },
        new() { Asn = "AS57572", Name = "Lesta Games (Мир Танков / Кораблей)", Enabled = true },
        new() { Asn = "AS58076", Name = "Game Stream (Lesta/Wargaming инфраструктура)", Enabled = true },
        new() { Asn = "AS4356", Name = "Epic Games (HQ / Fortnite)", Enabled = true },
        new() { Asn = "AS395701", Name = "Epic Games (DC2)", Enabled = true },
        new() { Asn = "AS200126", Name = "Epic Games (EU)", Enabled = true },
        new() { Asn = "AS22697", Name = "Roblox Corporation", Enabled = true },
        new() { Asn = "AS394977", Name = "Take-Two Interactive / Rockstar Games (EE)", Enabled = true },
        new() { Asn = "AS46555", Name = "Take-Two Interactive / Rockstar Games (NA)", Enabled = true },
    ];

    public static List<DomainRule> CreateDefaultDomainRules()
    {
        var bundledList = Path.Combine(AppContext.BaseDirectory, "lists", "ru-exclusions.txt");
        if (File.Exists(bundledList))
        {
            try
            {
                var text = File.ReadAllText(bundledList);
                var parsed = SiteListImporter.ParseText(text, RuleAction.Bypass);
                if (parsed.Domains.Count > 0)
                {
                    return parsed.Domains;
                }
            }
            catch
            {
                // Fall back to minimal list below
            }
        }

        return
        [
            new() { Pattern = "*.ru", Action = RuleAction.Bypass, Enabled = true, Category = CategoryCustom },
            new() { Pattern = "*.xn--p1ai", Action = RuleAction.Bypass, Enabled = true, Category = CategoryCustom },
            new() { Pattern = "*.su", Action = RuleAction.Bypass, Enabled = true, Category = CategoryCustom },
        ];
    }

    public static AppSettings CreateDefaultSettings() => new()
    {
        RoutingMode = RoutingMode.BypassSelected,
        BypassRussia = true,
        BypassGamingAsns = true,
        BypassAnimeSites = false,
        RouteCorporateSubnetsInWhitelistMode = true,
        GamingAsns = CreateDefaultGamingAsns(),
        DomainRules = CreateDefaultDomainRules(),
        CidrRules = [],
        AppRules = [],
        EnableLocalDnsProxy = true,
        SuppressIpv6Leak = true,
        MinimizeToTrayOnClose = true
    };
}
