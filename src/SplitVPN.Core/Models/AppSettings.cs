namespace SplitVPN.Core.Models;

public enum RoutingMode
{
    BypassSelected,
    VpnOnlySelected
}

public enum AppTheme
{
    Dark,
    Light
}

public enum RuleAction
{
    Bypass,
    ForceVpn
}

public enum AppRuleMode
{
    TrackAndBypassIps,
    AutoPauseVpn,
    AutoSwitchToWorkOnly
}

public sealed class VpnProfile
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;
    public string OvpnPath { get; set; } = string.Empty;
    public bool RequiresAuth { get; set; }
    public bool SaveCredentials { get; set; } = true;
    public DateTime? LastConnectedUtc { get; set; }
}

public sealed class AsnEntry
{
    public string Asn { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
}

public sealed class DomainRule
{
    public string Pattern { get; set; } = string.Empty;
    public RuleAction Action { get; set; } = RuleAction.Bypass;
    public bool Enabled { get; set; } = true;
    public string Category { get; set; } = "Пользовательские";
    public string Comment { get; set; } = string.Empty;
}

public sealed class CidrRule
{
    public string Cidr { get; set; } = string.Empty;
    public RuleAction Action { get; set; } = RuleAction.Bypass;
    public bool Enabled { get; set; } = true;
    public string Comment { get; set; } = string.Empty;
}

public sealed class AppRule
{
    public string ExeName { get; set; } = string.Empty;
    public string ExePath { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public AppRuleMode Mode { get; set; } = AppRuleMode.TrackAndBypassIps;
    public bool Enabled { get; set; } = true;
}

public sealed class AppSettings
{
    public string? SelectedProfileId { get; set; }
    public List<VpnProfile> Profiles { get; set; } = new();
    public RoutingMode RoutingMode { get; set; } = RoutingMode.BypassSelected;

    // Categories
    public bool BypassRussia { get; set; } = true;
    public bool BypassGamingAsns { get; set; } = true;
    public bool BypassAnimeSites { get; set; } = true;
    public bool RouteCorporateSubnetsInWhitelistMode { get; set; } = true;

    // Rules
    public List<AsnEntry> GamingAsns { get; set; } = new();
    public List<DomainRule> DomainRules { get; set; } = new();
    public List<CidrRule> CidrRules { get; set; } = new();
    public List<AppRule> AppRules { get; set; } = new();

    // App & Networking Settings
    public string OpenVpnExecutablePath { get; set; } = string.Empty;
    public bool EnableLocalDnsProxy { get; set; } = true;
    public string FallbackDnsServer { get; set; } = "1.1.1.1";
    public bool SuppressIpv6Leak { get; set; } = true;
    public bool MinimizeToTrayOnClose { get; set; } = true;
    public bool StartMinimized { get; set; } = false;
    public bool LaunchAtStartup { get; set; } = false;
    public bool AutoConnectOnStartup { get; set; } = false;
    public bool AutoUpdateDatabasesOnConnect { get; set; } = false;
    public DateTime? LastDatabaseUpdateUtc { get; set; }
    public AppTheme Theme { get; set; } = AppTheme.Dark;
}
