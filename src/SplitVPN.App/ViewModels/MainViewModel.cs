using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Media;
using SplitVPN.App.Themes;
using SplitVPN.Core.Models;
using SplitVPN.Core.Networking;
using SplitVPN.Core.Services;
using SplitVPN.Core.Storage;

namespace SplitVPN.App.ViewModels;

public sealed class EnumOption<T>(T value, string label)
{
    public T Value { get; } = value;
    public string Label { get; } = label;
    public override string ToString() => Label;
}

public sealed class ProfileItemViewModel : INotifyPropertyChanged
{
    public VpnProfile Profile { get; }
    public string Id => Profile.Id;
    public string Name => Profile.Name;
    public string Subtitle => Profile.RequiresAuth ? "Логин и пароль" : "Сертификат";

    private bool _isSelected;
    public bool IsSelected
    {
        get => _isSelected;
        set { if (_isSelected != value) { _isSelected = value; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsSelected))); } }
    }

    private bool _isConfirmingDelete;
    public bool IsConfirmingDelete
    {
        get => _isConfirmingDelete;
        set { if (_isConfirmingDelete != value) { _isConfirmingDelete = value; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsConfirmingDelete))); } }
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public ProfileItemViewModel(VpnProfile profile) => Profile = profile;
}

public sealed class MainViewModel : INotifyPropertyChanged
{
    private readonly SplitVpnController _controller;
    private readonly System.Windows.Threading.Dispatcher _dispatcher;
    private readonly List<MonitorEvent> _allEvents = new();
    private System.Windows.Threading.DispatcherTimer? _toastTimer;

    public event PropertyChangedEventHandler? PropertyChanged;

    public SplitVpnController Controller => _controller;
    public AppSettings Settings => _controller.Settings;

    public ObservableCollection<ProfileItemViewModel> Profiles { get; } = new();
    public ObservableCollection<DomainRule> DomainRules { get; } = new();
    public ObservableCollection<DomainRule> FilteredDomainRules { get; } = new();
    public ObservableCollection<CidrRule> CidrRules { get; } = new();
    public ObservableCollection<AppRule> AppRules { get; } = new();
    public ObservableCollection<MonitorEvent> FilteredEvents { get; } = new();

    public IReadOnlyList<EnumOption<RuleAction>> RuleActionOptions { get; } =
    [
        new(RuleAction.Bypass, "Мимо VPN"),
        new(RuleAction.ForceVpn, "Через VPN")
    ];

    public IReadOnlyList<EnumOption<AppRuleMode>> AppModeOptions { get; } =
    [
        new(AppRuleMode.TrackAndBypassIps, "Обход по IP"),
        new(AppRuleMode.AutoPauseVpn, "Авто-пауза VPN"),
        new(AppRuleMode.AutoSwitchToWorkOnly, "Только работа")
    ];

    public IReadOnlyList<string> MonitorFilterOptions { get; } = ["Все", "DNS", "Маршруты", "Игры", "OpenVPN", "Ошибки"];

    public bool HasProfiles => Profiles.Count > 0;
    public bool ShowEmptyProfiles => Profiles.Count == 0;

    public bool IsDarkTheme
    {
        get => Settings.Theme == AppTheme.Dark;
        set { if (value && Settings.Theme != AppTheme.Dark) SetTheme(AppTheme.Dark); }
    }

    public bool IsLightTheme
    {
        get => Settings.Theme == AppTheme.Light;
        set { if (value && Settings.Theme != AppTheme.Light) SetTheme(AppTheme.Light); }
    }

    public string ThemeIconKey => IsDarkTheme ? "IconSun" : "IconMoon";
    public string ThemeToggleTooltip => IsDarkTheme ? "Молочная светлая тема · Ctrl+T" : "Тёмная тема · Ctrl+T";

    public string SitesSummaryText
    {
        get
        {
            int total = Settings.DomainRules.Count + Settings.CidrRules.Count;
            int enabled = Settings.DomainRules.Count(d => d.Enabled) + Settings.CidrRules.Count(c => c.Enabled);
            return total == 0
                ? "Нажмите, чтобы импортировать список"
                : $"Правил: {total} (активно: {enabled})";
        }
    }

    public string SitesCountText => $"Показано {FilteredDomainRules.Count} из {DomainRules.Count}";
    public string CidrExpanderHeader => $"IP / CIDR ({CidrRules.Count})";

    public string AppsSummaryText
    {
        get
        {
            int total = Settings.AppRules.Count;
            int enabled = Settings.AppRules.Count(a => a.Enabled);
            return total == 0
                ? "Нажмите, чтобы выбрать игры и программы"
                : $"Активно: {enabled} из {total} · 0 драйверов ядра";
        }
    }

    public string ModeHintText => IsBypassMode
        ? "Весь зарубежный и рабочий трафик идёт в VPN, а выбранные сайты и игры — напрямую."
        : "Весь интернет идёт напрямую, а через VPN — только выбранные сайты и корпоративные сети.";

    private bool _hasPendingRuleChanges;
    public bool HasPendingRuleChanges
    {
        get => _hasPendingRuleChanges;
        private set => SetField(ref _hasPendingRuleChanges, value);
    }

    private string _siteSearch = string.Empty;
    public string SiteSearch
    {
        get => _siteSearch;
        set
        {
            if (SetField(ref _siteSearch, value))
            {
                RebuildFilteredSites();
            }
        }
    }

    private string _toastText = string.Empty;
    public string ToastText { get => _toastText; private set => SetField(ref _toastText, value); }

    private bool _isToastVisible;
    public bool IsToastVisible { get => _isToastVisible; private set => SetField(ref _isToastVisible, value); }

    private VpnProfile? _selectedProfile;
    public VpnProfile? SelectedProfile
    {
        get => _selectedProfile;
        set
        {
            if (SetField(ref _selectedProfile, value))
            {
                Settings.SelectedProfileId = value?.Id;
                foreach (var item in Profiles)
                {
                    item.IsSelected = item.Profile.Id == value?.Id;
                    item.IsConfirmingDelete = false;
                }
                _controller.SaveSettings();
                OnPropertyChanged(nameof(SelectedProfileName));
                OnPropertyChanged(nameof(CanResetCredentials));
            }
        }
    }

    public string SelectedProfileName => SelectedProfile?.Name ?? "Профиль не выбран";
    public bool CanResetCredentials => SelectedProfile is not null && _controller.HasSavedCredentials(SelectedProfile.Id);

    private VpnConnectionState _connectionState = VpnConnectionState.Disconnected;
    public VpnConnectionState ConnectionState
    {
        get => _connectionState;
        private set
        {
            if (SetField(ref _connectionState, value))
            {
                OnPropertyChanged(nameof(PowerButtonLabel));
                OnPropertyChanged(nameof(StatusBadgeBrush));
                OnPropertyChanged(nameof(PowerRingBrush));
                OnPropertyChanged(nameof(PowerButtonFillBrush));
                OnPropertyChanged(nameof(PowerButtonIconBrush));
                OnPropertyChanged(nameof(CanToggleConnect));
                OnPropertyChanged(nameof(IsConnected));
                OnPropertyChanged(nameof(IsConnectedOrBusy));
            }
        }
    }

    public bool IsConnected => ConnectionState == VpnConnectionState.Connected;
    public bool IsConnectedOrBusy => ConnectionState is VpnConnectionState.Connected or VpnConnectionState.Connecting or VpnConnectionState.ApplyingRoutes;

    private string _statusText = "Отключено";
    public string StatusText { get => _statusText; private set => SetField(ref _statusText, value); }

    private string _tunnelSubtext = "Выберите конфиг и нажмите подключить";
    public string TunnelSubtext { get => _tunnelSubtext; private set => SetField(ref _tunnelSubtext, value); }

    private string _compactStatsText = string.Empty;
    public string CompactStatsText { get => _compactStatsText; private set => SetField(ref _compactStatsText, value); }

    private string _dnsProxyStatusText = "Ожидание подключения";
    public string DnsProxyStatusText { get => _dnsProxyStatusText; private set => SetField(ref _dnsProxyStatusText, value); }

    private string _ipCheckResultText = "РФ vs VPN — нажмите для проверки";
    public string IpCheckResultText { get => _ipCheckResultText; set => SetField(ref _ipCheckResultText, value); }

    private string _databaseStatusText = string.Empty;
    public string DatabaseStatusText { get => _databaseStatusText; set => SetField(ref _databaseStatusText, value); }

    private string _domainTestInput = string.Empty;
    public string DomainTestInput { get => _domainTestInput; set => SetField(ref _domainTestInput, value); }

    private string _domainTestResult = string.Empty;
    public string DomainTestResult { get => _domainTestResult; set => SetField(ref _domainTestResult, value); }

    private System.Windows.Media.Brush _domainTestBrush = System.Windows.Media.Brushes.LightGray;
    public System.Windows.Media.Brush DomainTestBrush { get => _domainTestBrush; set => SetField(ref _domainTestBrush, value); }

    private string _newDomainPattern = string.Empty;
    public string NewDomainPattern { get => _newDomainPattern; set => SetField(ref _newDomainPattern, value); }

    private RuleAction _newDomainAction = RuleAction.Bypass;
    public RuleAction NewDomainAction { get => _newDomainAction; set => SetField(ref _newDomainAction, value); }

    private string _newCidr = string.Empty;
    public string NewCidr { get => _newCidr; set => SetField(ref _newCidr, value); }

    private RuleAction _newCidrAction = RuleAction.Bypass;
    public RuleAction NewCidrAction { get => _newCidrAction; set => SetField(ref _newCidrAction, value); }

    private string _monitorFilter = "Все";
    public string MonitorFilter
    {
        get => _monitorFilter;
        set { if (SetField(ref _monitorFilter, value)) RebuildFilteredEvents(); }
    }

    private string _monitorSearch = string.Empty;
    public string MonitorSearch
    {
        get => _monitorSearch;
        set { if (SetField(ref _monitorSearch, value)) RebuildFilteredEvents(); }
    }

    public bool IsBypassMode
    {
        get => Settings.RoutingMode == RoutingMode.BypassSelected;
        set
        {
            if (value && Settings.RoutingMode != RoutingMode.BypassSelected)
            {
                Settings.RoutingMode = RoutingMode.BypassSelected;
                NewDomainAction = RuleAction.Bypass;
                NewCidrAction = RuleAction.Bypass;
                MarkRulesChanged();
                OnPropertyChanged();
                OnPropertyChanged(nameof(IsWhitelistMode));
                OnPropertyChanged(nameof(ModeHintText));
            }
        }
    }

    public bool IsWhitelistMode
    {
        get => Settings.RoutingMode == RoutingMode.VpnOnlySelected;
        set
        {
            if (value && Settings.RoutingMode != RoutingMode.VpnOnlySelected)
            {
                Settings.RoutingMode = RoutingMode.VpnOnlySelected;
                NewDomainAction = RuleAction.ForceVpn;
                NewCidrAction = RuleAction.ForceVpn;
                MarkRulesChanged();
                OnPropertyChanged();
                OnPropertyChanged(nameof(IsBypassMode));
                OnPropertyChanged(nameof(ModeHintText));
            }
        }
    }

    public bool BypassRussia
    {
        get => Settings.BypassRussia;
        set { Settings.BypassRussia = value; MarkRulesChanged(); OnPropertyChanged(); }
    }

    public bool BypassGamingAsns
    {
        get => Settings.BypassGamingAsns;
        set { Settings.BypassGamingAsns = value; MarkRulesChanged(); OnPropertyChanged(); }
    }

    public bool RouteCorporateSubnetsInWhitelistMode
    {
        get => Settings.RouteCorporateSubnetsInWhitelistMode;
        set { Settings.RouteCorporateSubnetsInWhitelistMode = value; MarkRulesChanged(); OnPropertyChanged(); }
    }

    private bool _launchAtStartup;
    public bool LaunchAtStartup
    {
        get => _launchAtStartup;
        set
        {
            if (_launchAtStartup == value) return;
            var (ok, msg) = StartupManager.SetEnabled(value);
            if (ok)
            {
                _launchAtStartup = value;
                Settings.LaunchAtStartup = value;
                _controller.SaveSettings();
                OnPropertyChanged();
            }
            ShowToast(msg);
        }
    }

    public bool AutoConnectOnStartup
    {
        get => Settings.AutoConnectOnStartup;
        set { Settings.AutoConnectOnStartup = value; _controller.SaveSettings(); OnPropertyChanged(); }
    }

    public bool StartMinimized
    {
        get => Settings.StartMinimized;
        set { Settings.StartMinimized = value; _controller.SaveSettings(); OnPropertyChanged(); }
    }

    public bool MinimizeToTrayOnClose
    {
        get => Settings.MinimizeToTrayOnClose;
        set { Settings.MinimizeToTrayOnClose = value; _controller.SaveSettings(); OnPropertyChanged(); }
    }

    public bool EnableLocalDnsProxy
    {
        get => Settings.EnableLocalDnsProxy;
        set { Settings.EnableLocalDnsProxy = value; _controller.SaveSettings(); OnPropertyChanged(); }
    }

    public string FallbackDnsServer
    {
        get => Settings.FallbackDnsServer;
        set
        {
            var trimmed = value.Trim();
            if (string.IsNullOrEmpty(trimmed) || IPAddress.TryParse(trimmed, out _))
            {
                Settings.FallbackDnsServer = string.IsNullOrEmpty(trimmed) ? "1.1.1.1" : trimmed;
                _controller.SaveSettings();
                OnPropertyChanged();
            }
        }
    }

    public bool SuppressIpv6Leak
    {
        get => Settings.SuppressIpv6Leak;
        set { Settings.SuppressIpv6Leak = value; _controller.SaveSettings(); OnPropertyChanged(); }
    }

    public bool AutoUpdateDatabasesOnConnect
    {
        get => Settings.AutoUpdateDatabasesOnConnect;
        set { Settings.AutoUpdateDatabasesOnConnect = value; _controller.SaveSettings(); OnPropertyChanged(); }
    }

    public string OpenVpnPath
    {
        get => Settings.OpenVpnExecutablePath;
        set
        {
            Settings.OpenVpnExecutablePath = value;
            _controller.SaveSettings();
            OnPropertyChanged();
            OnPropertyChanged(nameof(DetectedOpenVpnStatus));
        }
    }

    public string DetectedOpenVpnStatus
    {
        get
        {
            var found = NetworkAdapterDetector.DetectOpenVpnExecutable(Settings.OpenVpnExecutablePath);
            return found is not null ? $"Найден: {found}" : "Не найден — укажите openvpn.exe";
        }
    }

    public string PowerButtonLabel => ConnectionState switch
    {
        VpnConnectionState.Connected => "Отключить",
        VpnConnectionState.Connecting or VpnConnectionState.ApplyingRoutes => "Отмена",
        VpnConnectionState.Disconnecting => "Отключение…",
        VpnConnectionState.PausedByGame => "Возобновить",
        _ => "Подключить"
    };

    public bool CanToggleConnect => ConnectionState != VpnConnectionState.Disconnecting;

    public System.Windows.Media.Brush StatusBadgeBrush => ConnectionState switch
    {
        VpnConnectionState.Connected => GetBrush("ArtSuccess", 71, 194, 132),
        VpnConnectionState.Connecting or VpnConnectionState.ApplyingRoutes or VpnConnectionState.Disconnecting => GetBrush("ArtWarning", 224, 166, 75),
        VpnConnectionState.PausedByGame => GetBrush("ArtAccent", 196, 176, 255),
        VpnConnectionState.Error => GetBrush("ArtDanger", 217, 75, 86),
        _ => GetBrush("ArtDim", 142, 142, 147)
    };

    public System.Windows.Media.Brush PowerRingBrush => ConnectionState switch
    {
        VpnConnectionState.Connected => GetBrush("ArtAccent", 196, 176, 255),
        VpnConnectionState.Connecting or VpnConnectionState.ApplyingRoutes or VpnConnectionState.Disconnecting => GetBrush("ArtWarning", 224, 166, 75),
        VpnConnectionState.Error => GetBrush("ArtDanger", 217, 75, 86),
        _ => GetBrush("ArtEdge", 52, 52, 57)
    };

    public System.Windows.Media.Brush PowerButtonFillBrush => ConnectionState switch
    {
        VpnConnectionState.Connected => GetBrush("ArtAccent", 196, 176, 255),
        _ => GetBrush("ArtPanel", 20, 20, 22)
    };

    public System.Windows.Media.Brush PowerButtonIconBrush => ConnectionState switch
    {
        VpnConnectionState.Connected => GetBrush("ArtInk", 14, 14, 16),
        VpnConnectionState.Connecting or VpnConnectionState.ApplyingRoutes => GetBrush("ArtWarning", 224, 166, 75),
        _ => GetBrush("ArtAccent", 196, 176, 255)
    };

    public MainViewModel(SplitVpnController controller)
    {
        _controller = controller;
        _dispatcher = System.Windows.Application.Current.Dispatcher;

        _launchAtStartup = StartupManager.IsEnabled();
        Settings.LaunchAtStartup = _launchAtStartup;

        _newDomainAction = Settings.RoutingMode == RoutingMode.VpnOnlySelected ? RuleAction.ForceVpn : RuleAction.Bypass;
        _newCidrAction = _newDomainAction;

        SyncCollectionsFromSettings();
        UpdateDatabaseStatusLabel();

        _controller.SnapshotChanged += snap => _dispatcher.BeginInvoke(() => ApplySnapshot(snap));
        _controller.EventLogged += evt => _dispatcher.BeginInvoke(() => AppendEvent(evt));
    }

    public void ToggleTheme() => SetTheme(IsDarkTheme ? AppTheme.Light : AppTheme.Dark);

    public void SetTheme(AppTheme theme)
    {
        Settings.Theme = theme;
        ThemeManager.ApplyTheme(theme);
        _controller.SaveSettings();
        OnPropertyChanged(nameof(IsDarkTheme));
        OnPropertyChanged(nameof(IsLightTheme));
        OnPropertyChanged(nameof(ThemeIconKey));
        OnPropertyChanged(nameof(ThemeToggleTooltip));
        OnPropertyChanged(nameof(StatusBadgeBrush));
        OnPropertyChanged(nameof(PowerRingBrush));
        OnPropertyChanged(nameof(PowerButtonFillBrush));
        OnPropertyChanged(nameof(PowerButtonIconBrush));
        ShowToast(IsDarkTheme ? "Тёмная тема" : "Молочная светлая тема");
    }

    public void ShowToast(string message)
    {
        ToastText = message;
        IsToastVisible = true;

        _toastTimer?.Stop();
        _toastTimer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(3.0) };
        _toastTimer.Tick += (_, _) =>
        {
            _toastTimer?.Stop();
            _toastTimer = null;
            IsToastVisible = false;
        };
        _toastTimer.Start();
    }

    public void SyncCollectionsFromSettings()
    {
        Profiles.Clear();
        foreach (var p in Settings.Profiles) Profiles.Add(new ProfileItemViewModel(p));

        _selectedProfile = Settings.Profiles.FirstOrDefault(p => p.Id == Settings.SelectedProfileId)
                           ?? Settings.Profiles.FirstOrDefault();
        foreach (var item in Profiles) item.IsSelected = item.Profile.Id == _selectedProfile?.Id;

        DomainRules.Clear();
        foreach (var r in Settings.DomainRules) DomainRules.Add(r);

        CidrRules.Clear();
        foreach (var c in Settings.CidrRules) CidrRules.Add(c);

        AppRules.Clear();
        foreach (var a in Settings.AppRules) AppRules.Add(a);

        RebuildFilteredSites();
        NotifySummaryChanges();
    }

    private void RebuildFilteredSites()
    {
        FilteredDomainRules.Clear();
        var search = _siteSearch.Trim();
        foreach (var rule in DomainRules)
        {
            if (search.Length == 0 || rule.Pattern.Contains(search, StringComparison.OrdinalIgnoreCase))
            {
                FilteredDomainRules.Add(rule);
            }
        }
        OnPropertyChanged(nameof(SitesCountText));
    }

    public void NotifyRuleItemChanged(bool isAppRule = false)
    {
        if (isAppRule)
        {
            _controller.SaveSettings();
            OnPropertyChanged(nameof(AppsSummaryText));
        }
        else
        {
            MarkRulesChanged();
            OnPropertyChanged(nameof(SitesSummaryText));
        }
    }

    public void SaveSettings() => _controller.SaveSettings();
    public void ClearPendingRuleChanges() => HasPendingRuleChanges = false;
    public void RefreshCredentialsState() => OnPropertyChanged(nameof(CanResetCredentials));

    public void ResetSelectedProfileCredentials()
    {
        if (SelectedProfile is null) return;
        _controller.RemoveCredentials(SelectedProfile.Id);
        OnPropertyChanged(nameof(CanResetCredentials));
        ShowToast($"Пароль сброшен: {SelectedProfile.Name}");
    }

    private void MarkRulesChanged()
    {
        _controller.SaveSettings();
        if (ConnectionState == VpnConnectionState.Connected) HasPendingRuleChanges = true;
    }

    public bool ImportProfile(string ovpnPath)
    {
        if (!File.Exists(ovpnPath)) return false;

        var existing = Settings.Profiles.FirstOrDefault(p => string.Equals(p.OvpnPath, ovpnPath, StringComparison.OrdinalIgnoreCase));
        if (existing is not null)
        {
            SelectedProfile = existing;
            ShowToast($"Выбран: {existing.Name}");
            return false;
        }

        var content = File.ReadAllText(ovpnPath);
        var profile = new VpnProfile
        {
            Name = Path.GetFileNameWithoutExtension(ovpnPath),
            OvpnPath = ovpnPath,
            RequiresAuth = OpenVpnConfigRewriter.RequiresCredentials(content),
            SaveCredentials = true
        };
        Settings.Profiles.Add(profile);
        Profiles.Add(new ProfileItemViewModel(profile));
        SelectedProfile = profile;
        SaveSettings();
        NotifySummaryChanges();
        ShowToast($"Добавлен: {profile.Name}");
        return true;
    }

    public void DeleteProfileConfirmed(ProfileItemViewModel item)
    {
        _controller.RemoveCredentials(item.Id);
        Settings.Profiles.Remove(item.Profile);
        Profiles.Remove(item);
        if (SelectedProfile?.Id == item.Id) SelectedProfile = Settings.Profiles.FirstOrDefault();
        SaveSettings();
        NotifySummaryChanges();
        ShowToast($"Удалён: {item.Name}");
    }

    public void CancelAllDeleteConfirmations()
    {
        foreach (var item in Profiles) item.IsConfirmingDelete = false;
    }

    public void ImportSitesFromFile(string filePath, bool replaceExisting)
    {
        if (!File.Exists(filePath))
        {
            ShowToast("Файл не найден");
            return;
        }

        var text = File.ReadAllText(filePath);
        var parsed = SiteListImporter.ParseText(text, NewDomainAction);

        if (replaceExisting)
        {
            Settings.DomainRules.Clear();
            Settings.CidrRules.Clear();
            DomainRules.Clear();
            CidrRules.Clear();
        }

        var existingDomains = new HashSet<string>(Settings.DomainRules.Select(d => DomainMatcher.NormalizeDomain(d.Pattern)), StringComparer.OrdinalIgnoreCase);
        var existingCidrs = new HashSet<string>(Settings.CidrRules.Select(c => c.Cidr.Trim()), StringComparer.OrdinalIgnoreCase);

        int addedDomains = 0;
        foreach (var d in parsed.Domains)
        {
            var norm = DomainMatcher.NormalizeDomain(d.Pattern);
            if (existingDomains.Add(norm))
            {
                Settings.DomainRules.Add(d);
                DomainRules.Add(d);
                addedDomains++;
            }
        }

        int addedCidrs = 0;
        foreach (var c in parsed.Cidrs)
        {
            if (existingCidrs.Add(c.Cidr.Trim()))
            {
                Settings.CidrRules.Add(c);
                CidrRules.Add(c);
                addedCidrs++;
            }
        }

        RebuildFilteredSites();
        MarkRulesChanged();
        OnPropertyChanged(nameof(SitesSummaryText));
        OnPropertyChanged(nameof(CidrExpanderHeader));

        var notes = new List<string>();
        if (parsed.SkippedLocalOrPrivate > 0) notes.Add($"пропущено локальных/приватных: {parsed.SkippedLocalOrPrivate}");
        if (parsed.SkippedDuplicates > 0) notes.Add($"дублей: {parsed.SkippedDuplicates}");
        var suffix = notes.Count > 0 ? $" ({string.Join(", ", notes)})" : string.Empty;
        ShowToast($"Импортировано: {addedDomains} доменов, {addedCidrs} CIDR{suffix}");
    }

    public void ExportSitesToFile(string filePath)
    {
        var content = SiteListImporter.ExportToText(Settings.DomainRules, Settings.CidrRules);
        File.WriteAllText(filePath, content, new System.Text.UTF8Encoding(false));
        ShowToast($"Экспортировано: {Settings.DomainRules.Count + Settings.CidrRules.Count} записей");
    }

    public void ClearAllSites()
    {
        Settings.DomainRules.Clear();
        Settings.CidrRules.Clear();
        DomainRules.Clear();
        FilteredDomainRules.Clear();
        CidrRules.Clear();
        MarkRulesChanged();
        OnPropertyChanged(nameof(SitesSummaryText));
        OnPropertyChanged(nameof(SitesCountText));
        OnPropertyChanged(nameof(CidrExpanderHeader));
        ShowToast("Список сайтов очищен");
    }

    public void AddDomainRule()
    {
        var raw = NewDomainPattern.Trim();
        if (string.IsNullOrEmpty(raw)) return;

        var parsed = SiteListImporter.ParseText(raw, NewDomainAction);
        if (parsed.Domains.Count == 0 && parsed.Cidrs.Count == 0)
        {
            ShowToast(parsed.SkippedLocalOrPrivate > 0
                ? "Локальные/приватные адреса пропущены"
                : "Некорректный домен или IP/CIDR");
            return;
        }

        var existingDomains = new HashSet<string>(Settings.DomainRules.Select(d => DomainMatcher.NormalizeDomain(d.Pattern)), StringComparer.OrdinalIgnoreCase);
        var existingCidrs = new HashSet<string>(Settings.CidrRules.Select(c => c.Cidr.Trim()), StringComparer.OrdinalIgnoreCase);

        int addedD = 0, addedC = 0;
        for (int i = parsed.Domains.Count - 1; i >= 0; i--)
        {
            var d = parsed.Domains[i];
            if (existingDomains.Add(DomainMatcher.NormalizeDomain(d.Pattern)))
            {
                Settings.DomainRules.Insert(0, d);
                DomainRules.Insert(0, d);
                addedD++;
            }
        }
        for (int i = parsed.Cidrs.Count - 1; i >= 0; i--)
        {
            var c = parsed.Cidrs[i];
            if (existingCidrs.Add(c.Cidr.Trim()))
            {
                Settings.CidrRules.Insert(0, c);
                CidrRules.Insert(0, c);
                addedC++;
            }
        }

        NewDomainPattern = string.Empty;
        RebuildFilteredSites();
        MarkRulesChanged();
        OnPropertyChanged(nameof(SitesSummaryText));
        OnPropertyChanged(nameof(CidrExpanderHeader));

        ShowToast(addedD + addedC == 1
            ? $"Добавлено: {(addedD == 1 ? DomainRules[0].Pattern : CidrRules[0].Cidr)}"
            : $"Добавлено: {addedD} доменов, {addedC} CIDR");
    }

    public void RemoveDomainRule(DomainRule rule)
    {
        Settings.DomainRules.Remove(rule);
        DomainRules.Remove(rule);
        FilteredDomainRules.Remove(rule);
        MarkRulesChanged();
        OnPropertyChanged(nameof(SitesSummaryText));
        OnPropertyChanged(nameof(SitesCountText));
    }

    public void AddCidrRule()
    {
        var raw = NewCidr.Trim();
        if (!CidrAggregator.TryParseCidr(raw, allowPrivate: true, out _))
        {
            ShowToast("Некорректный IPv4 / CIDR");
            return;
        }

        var rule = new CidrRule { Cidr = raw, Action = NewCidrAction, Enabled = true, Comment = "Вручную" };
        Settings.CidrRules.Insert(0, rule);
        CidrRules.Insert(0, rule);
        NewCidr = string.Empty;
        MarkRulesChanged();
        OnPropertyChanged(nameof(SitesSummaryText));
        OnPropertyChanged(nameof(CidrExpanderHeader));
        ShowToast($"Добавлено: {rule.Cidr}");
    }

    public void RemoveCidrRule(CidrRule rule)
    {
        Settings.CidrRules.Remove(rule);
        CidrRules.Remove(rule);
        MarkRulesChanged();
        OnPropertyChanged(nameof(SitesSummaryText));
        OnPropertyChanged(nameof(CidrExpanderHeader));
    }

    public bool AddAppRule(string exePath, string? fallbackName = null)
    {
        var exeName = !string.IsNullOrEmpty(exePath) ? Path.GetFileName(exePath) : (fallbackName ?? string.Empty);
        if (string.IsNullOrWhiteSpace(exeName)) return false;
        if (Settings.AppRules.Any(a => string.Equals(a.ExeName, exeName, StringComparison.OrdinalIgnoreCase))) return false;

        var rule = new AppRule
        {
            ExeName = exeName,
            ExePath = exePath,
            DisplayName = Path.GetFileNameWithoutExtension(exeName),
            Mode = AppRuleMode.TrackAndBypassIps,
            Enabled = true
        };
        Settings.AppRules.Add(rule);
        AppRules.Add(rule);
        SaveSettings();
        OnPropertyChanged(nameof(AppsSummaryText));
        return true;
    }

    public void RemoveAppRule(AppRule rule)
    {
        Settings.AppRules.Remove(rule);
        AppRules.Remove(rule);
        SaveSettings();
        OnPropertyChanged(nameof(AppsSummaryText));
        ShowToast($"Удалено: {rule.ExeName}");
    }

    public void ClearEvents()
    {
        _allEvents.Clear();
        FilteredEvents.Clear();
        ShowToast("Журнал очищен");
    }

    public string ExportEventsText() =>
        string.Join(Environment.NewLine, _allEvents.Select(e => $"[{e.TimeText}] [{e.Kind}] {e.Source} -> {e.Destination} ({e.Action}): {e.Message}"));

    public void UpdateDatabaseStatusLabel()
    {
        DatabaseStatusText = Settings.LastDatabaseUpdateUtc.HasValue
            ? $"Обновлено: {Settings.LastDatabaseUpdateUtc.Value.ToLocalTime():dd.MM.yyyy HH:mm}"
            : "Подгрузятся при подключении или вручную";
    }

    private void NotifySummaryChanges()
    {
        OnPropertyChanged(nameof(SelectedProfile));
        OnPropertyChanged(nameof(SelectedProfileName));
        OnPropertyChanged(nameof(CanResetCredentials));
        OnPropertyChanged(nameof(HasProfiles));
        OnPropertyChanged(nameof(ShowEmptyProfiles));
        OnPropertyChanged(nameof(SitesSummaryText));
        OnPropertyChanged(nameof(SitesCountText));
        OnPropertyChanged(nameof(CidrExpanderHeader));
        OnPropertyChanged(nameof(AppsSummaryText));
    }

    private void ApplySnapshot(ConnectionSnapshot snap)
    {
        ConnectionState = snap.State;
        StatusText = snap.StatusText;
        DnsProxyStatusText = snap.DnsProxyStatusMessage;

        if (snap.State == VpnConnectionState.Connected)
        {
            TunnelSubtext = $"{snap.ActiveProfileName} · {snap.TunnelIp}";
            int dyn = snap.DynamicDnsRouteCount + snap.TrackedAppRouteCount;
            CompactStatsText = $"↓ {FormatSpeed(snap.DownloadBps)}  ↑ {FormatSpeed(snap.UploadBps)}  ·  Мимо: {snap.BypassRouteCount:N0}  ·  DNS/Игры: {dyn}";
        }
        else if (snap.State is VpnConnectionState.Connecting or VpnConnectionState.ApplyingRoutes or VpnConnectionState.Disconnecting)
        {
            TunnelSubtext = snap.ActiveProfileName ?? SelectedProfileName;
            CompactStatsText = snap.PhysicalAdapterName is not null ? $"Сеть: {snap.PhysicalAdapterName}" : string.Empty;
        }
        else if (snap.State == VpnConnectionState.PausedByGame)
        {
            TunnelSubtext = $"Пауза из-за игры: {snap.ActiveGameOverride}";
            CompactStatsText = string.Empty;
        }
        else
        {
            TunnelSubtext = SelectedProfile is not null ? $"Готов: {SelectedProfile.Name}" : "Добавьте файл .ovpn ниже";
            CompactStatsText = string.Empty;
            HasPendingRuleChanges = false;
        }
    }

    private void AppendEvent(MonitorEvent evt)
    {
        _allEvents.Insert(0, evt);
        if (_allEvents.Count > 1000) _allEvents.RemoveAt(_allEvents.Count - 1);

        if (MatchesMonitorFilter(evt))
        {
            FilteredEvents.Insert(0, evt);
            if (FilteredEvents.Count > 400) FilteredEvents.RemoveAt(FilteredEvents.Count - 1);
        }
    }

    private void RebuildFilteredEvents()
    {
        FilteredEvents.Clear();
        foreach (var evt in _allEvents.Where(MatchesMonitorFilter).Take(400)) FilteredEvents.Add(evt);
    }

    private bool MatchesMonitorFilter(MonitorEvent evt)
    {
        bool kindOk = MonitorFilter switch
        {
            "DNS" => evt.Kind == MonitorEventKind.Dns,
            "Маршруты" => evt.Kind == MonitorEventKind.Route,
            "Игры" => evt.Kind == MonitorEventKind.App,
            "OpenVPN" => evt.Kind == MonitorEventKind.OpenVpn,
            "Ошибки" => evt.Kind == MonitorEventKind.Error,
            _ => true
        };
        if (!kindOk) return false;

        var search = MonitorSearch.Trim();
        if (search.Length == 0) return true;

        return evt.Source.Contains(search, StringComparison.OrdinalIgnoreCase) ||
               evt.Destination.Contains(search, StringComparison.OrdinalIgnoreCase) ||
               evt.Message.Contains(search, StringComparison.OrdinalIgnoreCase) ||
               evt.Action.Contains(search, StringComparison.OrdinalIgnoreCase);
    }

    private static System.Windows.Media.Brush GetBrush(string key, byte r, byte g, byte b) =>
        System.Windows.Application.Current?.TryFindResource(key) is System.Windows.Media.Brush brush
            ? brush
            : new SolidColorBrush(System.Windows.Media.Color.FromRgb(r, g, b));

    private static string FormatSpeed(long bps) =>
        bps >= 1024 * 1024 ? $"{bps / 1048576.0:0.0} МБ/с" : $"{bps / 1024.0:0.0} КБ/с";

    private bool SetField<T>(ref T field, T value, [CallerMemberName] string? propName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        OnPropertyChanged(propName);
        return true;
    }

    private void OnPropertyChanged([CallerMemberName] string? propName = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propName));
}
