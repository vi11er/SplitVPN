using System.Diagnostics;
using SplitVPN.Core.Models;
using SplitVPN.Core.Networking;
using SplitVPN.Core.Storage;

namespace SplitVPN.Core.Services;

public sealed class SplitVpnController : IDisposable
{
    private readonly SettingsStore _settingsStore;
    private readonly CredentialStore _credentialStore;
    private readonly WinIpRouteManager _routeManager;
    private readonly RouteDatabaseService _databaseService;
    private readonly OpenVpnProcessManager _openVpn;
    private readonly LocalDnsProxy _dnsProxy;
    private readonly ProcessConnectionTracker _appTracker;
    private readonly RouteTesterService _routeTester = new();
    private readonly string _sessionLogPath;
    private readonly object _sessionLogLock = new();

    private AppSettings _settings;
    private CompiledRoutePlan? _activePlan;
    private VpnProfile? _activeProfile;
    private StoredCredentials? _sessionCredentials;
    private PhysicalAdapterInfo? _physicalAdapter;
    private VpnAdapterInfo? _vpnAdapter;
    private Stopwatch? _connectStopwatch;
    private RoutingMode _connectedRoutingMode;
    private bool _pausedByGame;
    private bool _workOnlyOverrideByGame;
    private RoutingMode? _modeBeforeGameOverride;
    private bool _isUserDisconnecting;
    private CancellationTokenSource? _connectAttemptCts;
    private string _lastOpenVpnState = string.Empty;

    public ConnectionSnapshot Snapshot { get; } = new();
    public AppSettings Settings => _settings;
    public CompiledRoutePlan? ActivePlan => _activePlan;

    public event Action<ConnectionSnapshot>? SnapshotChanged;
    public event Action<MonitorEvent>? EventLogged;
    public event Action<string>? AuthPromptNeeded;

    public SplitVpnController(SettingsStore? settingsStore = null)
    {
        _settingsStore = settingsStore ?? new SettingsStore();
        _sessionLogPath = Path.Combine(_settingsStore.DataDirectory, "splitvpn.log");
        _credentialStore = new CredentialStore(_settingsStore.DataDirectory);
        _routeManager = new WinIpRouteManager(_settingsStore.DataDirectory);
        _databaseService = new RouteDatabaseService(_settingsStore);
        _settings = _settingsStore.Load();

        _openVpn = new OpenVpnProcessManager(EmitEvent, Path.Combine(_settingsStore.DataDirectory, "openvpn.log"));
        _openVpn.StateChanged += OnOpenVpnStateChanged;
        _openVpn.TunnelConnected += OnOpenVpnConnected;
        _openVpn.TrafficUpdated += OnTrafficUpdated;
        _openVpn.AuthFailed += OnOpenVpnAuthFailed;
        _openVpn.Disconnected += OnOpenVpnDisconnected;

        _dnsProxy = new LocalDnsProxy(
            _routeManager,
            EmitEvent,
            count =>
            {
                Snapshot.DynamicDnsRouteCount = count;
                RaiseSnapshot();
            });

        _appTracker = new ProcessConnectionTracker(
            _routeManager,
            EmitEvent,
            count =>
            {
                Snapshot.TrackedAppRouteCount = count;
                RaiseSnapshot();
            },
            OnGameLifecycleChanged);

        _appTracker.Start(_settings);
    }

    public void SaveSettings()
    {
        _settingsStore.Save(_settings);
        _dnsProxy.UpdateRules(_settings);
        _appTracker.UpdateSettings(_settings);
    }

    public StoredCredentials? GetSavedCredentials(string profileId) => _credentialStore.Get(profileId);
    public bool HasSavedCredentials(string profileId) => _credentialStore.Get(profileId) is not null;

    public void SaveCredentials(string profileId, string username, string password, bool persist)
    {
        _sessionCredentials = new StoredCredentials(username, password);
        if (persist)
        {
            _credentialStore.Save(profileId, username, password);
        }
    }

    public void RemoveCredentials(string profileId)
    {
        if (_activeProfile?.Id == profileId)
        {
            _sessionCredentials = null;
        }
        _credentialStore.Remove(profileId);
    }

    public int CleanupStaleRoutes()
    {
        var removed = _routeManager.CleanupStaleRoutes();
        EmitEvent(new MonitorEvent
        {
            Kind = MonitorEventKind.Route,
            Source = "Восстановление",
            Action = "Очистка",
            Message = $"Удалено зависших маршрутов: {removed}"
        });
        return removed;
    }

    public async Task RefreshDatabasesAsync(IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var (ruCount, asnCount) = await _databaseService.RefreshDatabasesAsync(_settings, progress, ct).ConfigureAwait(false);
        EmitEvent(new MonitorEvent
        {
            Kind = MonitorEventKind.Route,
            Source = "Базы GeoIP/ASN",
            Action = "Обновлено",
            Message = $"РФ-подсетей: {ruCount}, игровых префиксов: {asnCount}"
        });
    }

    public Task<RouteTestVerdict> TestDomainAsync(string input, CancellationToken ct = default)
    {
        return _routeTester.TestAsync(input, _settings, _activePlan, _vpnAdapter?.InterfaceIndex, ct);
    }

    public Task<ExternalIpCheckResult> CheckExternalIpsAsync(CancellationToken ct = default)
    {
        return _routeTester.CheckExternalIpsAsync(ct);
    }

    public async Task ConnectAsync(VpnProfile profile, StoredCredentials? credentials = null, CancellationToken ct = default)
    {
        CancelConnectAttempt();
        _connectAttemptCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var attemptToken = _connectAttemptCts.Token;

        _isUserDisconnecting = false;
        _lastOpenVpnState = string.Empty;
        _activeProfile = profile;
        _connectStopwatch = Stopwatch.StartNew();

        var ovpnExe = NetworkAdapterDetector.DetectOpenVpnExecutable(_settings.OpenVpnExecutablePath);
        if (ovpnExe is null)
        {
            SetError("Не найден openvpn.exe. Установите OpenVPN или укажите путь в Настройках.");
            return;
        }

        if (!File.Exists(profile.OvpnPath))
        {
            SetError($"Файл профиля не найден: {profile.OvpnPath}");
            return;
        }

        _physicalAdapter = NetworkAdapterDetector.DetectPhysicalAdapter();
        if (_physicalAdapter is null)
        {
            SetError("Не найден активный физический сетевой адаптер (Ethernet/Wi-Fi).");
            return;
        }

        Snapshot.State = VpnConnectionState.Connecting;
        Snapshot.StatusText = "Подключение к серверу...";
        Snapshot.ActiveProfileName = profile.Name;
        Snapshot.PhysicalAdapterName = _physicalAdapter.InterfaceName;
        Snapshot.PhysicalGateway = _physicalAdapter.GatewayIp;
        Snapshot.LastError = null;
        ResetSessionLog(profile.Name, _settings.RoutingMode, _settings.EnableLocalDnsProxy, _physicalAdapter.InterfaceName);
        RaiseSnapshot();

        var conflictingVpns = NetworkAdapterDetector.DetectActiveFullTunnelVpnAdapters();
        if (conflictingVpns.Count > 0)
        {
            EmitEvent(new MonitorEvent
            {
                Kind = MonitorEventKind.Error,
                Source = "Сеть",
                Action = "Конфликт VPN",
                Message = $"Активен другой VPN ({string.Join(", ", conflictingVpns)}). Рекомендуется отключить его перед подключением."
            });
        }

        // Remove any stale routes from previous abnormal exit
        _routeManager.CleanupStaleRoutes();

        try
        {
            if (_settings.AutoUpdateDatabasesOnConnect)
            {
                await RefreshDatabasesAsync(ct: attemptToken).ConfigureAwait(false);
            }

            // When LocalDnsProxy is enabled, skip blocking pre-resolve of 800+ domains so connect stays ~1-2s!
            bool preResolveDomains = !_settings.EnableLocalDnsProxy;
            var planTask = _databaseService.BuildRoutePlanAsync(_settings, _physicalAdapter, resolveDomains: preResolveDomains, ct: attemptToken);

            int mgmtPort = OpenVpnProcessManager.FindFreeTcpPort();
            _connectedRoutingMode = _settings.RoutingMode;
            var prepared = OpenVpnConfigRewriter.PrepareRuntimeConfig(
                profile.OvpnPath,
                profile.Id,
                mgmtPort,
                _settings.RoutingMode,
                stripBlockOutsideDns: _settings.EnableLocalDnsProxy || _settings.RoutingMode == RoutingMode.VpnOnlySelected);

            if (prepared.StrippedBulkRouteCount > 0)
            {
                EmitEvent(new MonitorEvent
                {
                    Kind = MonitorEventKind.Info,
                    Source = profile.Name,
                    Action = "Оптимизация",
                    Message = $"Удалено {prepared.StrippedBulkRouteCount} старых маршрутов из .ovpn — они применятся мгновенно через WinAPI"
                });
            }

            var creds = credentials ?? _sessionCredentials ?? _credentialStore.Get(profile.Id);
            if (prepared.RequiresAuthPrompt && (creds is null || string.IsNullOrEmpty(creds.Username)))
            {
                CancelConnectAttempt();
                Snapshot.State = VpnConnectionState.Disconnected;
                Snapshot.StatusText = "Требуется логин и пароль";
                RaiseSnapshot();
                AuthPromptNeeded?.Invoke("Введите логин и пароль для профиля");
                return;
            }

            _activePlan = await planTask.ConfigureAwait(false);
            attemptToken.ThrowIfCancellationRequested();

            await _openVpn.StartAsync(
                ovpnExe,
                prepared.RuntimeConfigPath,
                mgmtPort,
                creds?.Username,
                creds?.Password,
                attemptToken).ConfigureAwait(false);

            _ = WatchConnectTimeoutAsync(attemptToken, conflictingVpns);
        }
        catch (OperationCanceledException)
        {
            if (!_isUserDisconnecting)
            {
                SetError("Подключение отменено.");
            }
        }
        catch (Exception ex)
        {
            SetError($"Ошибка запуска OpenVPN: {ex.Message}");
        }
    }

    public async Task DisconnectAsync(bool keepPausedFlag = false)
    {
        CancelConnectAttempt();
        _isUserDisconnecting = !keepPausedFlag;
        Snapshot.State = VpnConnectionState.Disconnecting;
        Snapshot.StatusText = "Отключение...";
        RaiseSnapshot();

        _appTracker.SetTunnelContext(false, null, null);
        _dnsProxy.Stop();
        var removed = _routeManager.RemoveAllManagedRoutes();
        await _openVpn.StopAsync().ConfigureAwait(false);

        Snapshot.BypassRouteCount = 0;
        Snapshot.ForceVpnRouteCount = 0;
        Snapshot.DynamicDnsRouteCount = 0;
        Snapshot.TrackedAppRouteCount = 0;
        Snapshot.DownloadBps = 0;
        Snapshot.UploadBps = 0;
        Snapshot.DnsProxyActive = false;
        Snapshot.DnsProxyStatusMessage = "Остановлен";
        Snapshot.TunnelIp = null;
        Snapshot.VpnGateway = null;
        Snapshot.VpnAdapterName = null;

        if (!keepPausedFlag)
        {
            _pausedByGame = false;
            _workOnlyOverrideByGame = false;
            Snapshot.ActiveGameOverride = null;
            Snapshot.State = VpnConnectionState.Disconnected;
            Snapshot.StatusText = $"Отключено (удалено маршрутов: {removed})";
        }
        else
        {
            Snapshot.State = VpnConnectionState.PausedByGame;
            Snapshot.StatusText = $"На паузе (запущена игра: {Snapshot.ActiveGameOverride})";
        }

        RaiseSnapshot();
        EmitEvent(new MonitorEvent
        {
            Kind = MonitorEventKind.Route,
            Source = "SplitVPN",
            Action = "Отключено",
            Message = $"Удалено маршрутов: {removed}"
        });
    }

    public async Task ApplyLiveRulesAsync()
    {
        SaveSettings();
        if (Snapshot.State != VpnConnectionState.Connected || _physicalAdapter is null || _vpnAdapter is null)
        {
            return;
        }

        // Changing RoutingMode requires updating redirect-gateway & block-outside-dns in OpenVPN
        if (_settings.RoutingMode != _connectedRoutingMode && _activeProfile is not null)
        {
            EmitEvent(new MonitorEvent
            {
                Kind = MonitorEventKind.Route,
                Source = "SplitVPN",
                Action = "Переключение",
                Message = "Переподключение для смены режима туннелирования"
            });
            await ConnectAsync(_activeProfile).ConfigureAwait(false);
            return;
        }

        bool preResolveDomains = !_settings.EnableLocalDnsProxy;
        var plan = await _databaseService.BuildRoutePlanAsync(_settings, _physicalAdapter, resolveDomains: preResolveDomains).ConfigureAwait(false);
        _activePlan = plan;
        _routeManager.RemoveAllManagedRoutes();
        var (bypassCount, forceCount) = ApplyPlanToKernel(plan, _physicalAdapter, _vpnAdapter, Snapshot.VpnGateway ?? string.Empty);
        Snapshot.BypassRouteCount = bypassCount;
        Snapshot.ForceVpnRouteCount = forceCount;
        _dnsProxy.UpdateRules(_settings);
        RaiseSnapshot();
    }

    private async void OnOpenVpnAuthFailed(string msg)
    {
        CancelConnectAttempt();
        _sessionCredentials = null;
        _isUserDisconnecting = true;
        _dnsProxy.Stop();
        _appTracker.SetTunnelContext(false, null, null);
        _routeManager.RemoveAllManagedRoutes();
        await _openVpn.StopAsync().ConfigureAwait(false);
        Snapshot.State = VpnConnectionState.Disconnected;
        Snapshot.StatusText = msg;
        RaiseSnapshot();
        AuthPromptNeeded?.Invoke(msg);
    }

    private void OnOpenVpnStateChanged(string state)
    {
        _lastOpenVpnState = state;
        if (Snapshot.State == VpnConnectionState.Connected && state == "CONNECTED")
        {
            return;
        }

        var label = state switch
        {
            "RESOLVE" => "Поиск адреса сервера...",
            "TCP_CONNECT" => "Подключение по TCP...",
            "WAIT" => "Ожидание ответа сервера...",
            "AUTH" => "Авторизация...",
            "GET_CONFIG" => "Получение настроек VPN...",
            "ASSIGN_IP" => "Назначение IP туннелю...",
            "ADD_ROUTES" => "Подготовка маршрутов...",
            "RECONNECTING" => "Переподключение...",
            "CONNECTED" => "Туннель поднят...",
            "EXITING" => "Завершение OpenVPN...",
            _ => state
        };

        Snapshot.StatusText = label;
        EmitEvent(new MonitorEvent
        {
            Kind = MonitorEventKind.OpenVpn,
            Source = "OpenVPN",
            Action = state,
            Message = label
        });
        RaiseSnapshot();
    }

    private async void OnOpenVpnConnected(OpenVpnConnectedArgs args)
    {
        CancelConnectAttempt();
        try
        {
            Snapshot.State = VpnConnectionState.ApplyingRoutes;
            Snapshot.StatusText = "Применение маршрутов через WinAPI...";
            Snapshot.TunnelIp = args.TunnelIp;
            Snapshot.RemoteServerIp = args.RemoteServerIp;
            Snapshot.VpnGateway = args.VpnGateway;
            Snapshot.PushedDnsServers = args.PushedDnsServers;
            RaiseSnapshot();

            // Wait briefly for Windows to expose the newly assigned tunnel IP on NetworkInterface
            VpnAdapterInfo? vpnAdapter = null;
            for (int i = 0; i < 15; i++)
            {
                vpnAdapter = NetworkAdapterDetector.DetectVpnAdapterByTunnelIp(args.TunnelIp);
                if (vpnAdapter is not null)
                {
                    break;
                }
                await Task.Delay(200).ConfigureAwait(false);
            }

            _vpnAdapter = vpnAdapter;
            Snapshot.VpnAdapterName = vpnAdapter?.InterfaceName;

            if (_physicalAdapter is not null)
            {
                bool preResolveDomains = !_settings.EnableLocalDnsProxy;
                _activePlan ??= await _databaseService.BuildRoutePlanAsync(_settings, _physicalAdapter, resolveDomains: preResolveDomains).ConfigureAwait(false);
                var (bypassAdded, forceAdded) = ApplyPlanToKernel(_activePlan, _physicalAdapter, vpnAdapter, args.VpnGateway);
                Snapshot.BypassRouteCount = bypassAdded;
                Snapshot.ForceVpnRouteCount = forceAdded;
            }

            if (_settings.EnableLocalDnsProxy && _physicalAdapter is not null && vpnAdapter is not null)
            {
                bool ok = _dnsProxy.Start(
                    _settings,
                    _physicalAdapter,
                    vpnAdapter,
                    args.VpnGateway,
                    args.RemoteServerIp,
                    args.PushedDnsServers);
                Snapshot.DnsProxyActive = ok;
                Snapshot.DnsProxyStatusMessage = _dnsProxy.StatusMessage;

                // Fallback: if port 53 was occupied, pre-resolve concrete domains asynchronously in background
                if (!ok)
                {
                    _ = Task.Run(() => BackgroundResolveDomainsAsync(_physicalAdapter, vpnAdapter, args.VpnGateway));
                }
            }
            else
            {
                Snapshot.DnsProxyActive = false;
                Snapshot.DnsProxyStatusMessage = _settings.EnableLocalDnsProxy ? "Адаптер VPN не обнаружен" : "Отключён в настройках";
            }

            _appTracker.SetTunnelContext(true, _physicalAdapter, args.RemoteServerIp);

            _connectStopwatch?.Stop();
            Snapshot.ConnectDurationMs = _connectStopwatch?.ElapsedMilliseconds ?? 0;
            Snapshot.State = VpnConnectionState.Connected;
            Snapshot.StatusText = $"Подключено за {Snapshot.ConnectDurationMs / 1000.0:0.0} с";

            if (_activeProfile is not null)
            {
                _activeProfile.LastConnectedUtc = DateTime.UtcNow;
                _settingsStore.Save(_settings);
            }

            RaiseSnapshot();
        }
        catch (Exception ex)
        {
            SetError($"Ошибка применения маршрутов: {ex.Message}");
        }
    }

    private async Task BackgroundResolveDomainsAsync(PhysicalAdapterInfo physical, VpnAdapterInfo vpn, string vpnGateway)
    {
        try
        {
            var plan = await _databaseService.BuildRoutePlanAsync(_settings, physical, resolveDomains: true).ConfigureAwait(false);
            if (Snapshot.State != VpnConnectionState.Connected) return;
            _activePlan = plan;
            var (bypassAdded, forceAdded) = ApplyPlanToKernel(plan, physical, vpn, vpnGateway);
            Snapshot.BypassRouteCount = bypassAdded;
            Snapshot.ForceVpnRouteCount = forceAdded;
            RaiseSnapshot();
        }
        catch { }
    }

    private (int BypassCount, int ForceCount) ApplyPlanToKernel(
        CompiledRoutePlan plan,
        PhysicalAdapterInfo physical,
        VpnAdapterInfo? vpn,
        string vpnGateway)
    {
        var sw = Stopwatch.StartNew();
        var specs = new List<RouteSpec>(plan.BypassCidrs.Count + plan.ForceVpnCidrs.Count);

        // Protect critical VPN infrastructure IPs (gateway, server, tunnel IP, DNS, RFC1918 tunnel /24)
        var protectedIps = new HashSet<uint>();
        foreach (var rawIp in Snapshot.PushedDnsServers
                     .Concat([vpnGateway, Snapshot.RemoteServerIp ?? string.Empty, Snapshot.TunnelIp ?? string.Empty]))
        {
            if (System.Net.IPAddress.TryParse(rawIp, out var ip) && CidrAggregator.TryToHostOrderUInt32(ip, out var host))
            {
                protectedIps.Add(host);
            }
        }

        uint? protectedTunnelSubnet24 = null;
        if (System.Net.IPAddress.TryParse(Snapshot.TunnelIp, out var tunIp) &&
            CidrAggregator.TryToHostOrderUInt32(tunIp, out var tunHost) &&
            CidrAggregator.IsPrivateOrReserved(tunHost))
        {
            protectedTunnelSubnet24 = tunHost & 0xFFFFFF00u;
        }

        int skippedProtected = 0;
        foreach (var cidr in plan.BypassCidrs)
        {
            bool coversProtected = protectedIps.Any(p => cidr.Contains(p)) ||
                                   (protectedTunnelSubnet24.HasValue && cidr.Contains(protectedTunnelSubnet24.Value));
            if (coversProtected)
            {
                skippedProtected++;
                continue;
            }

            specs.Add(new RouteSpec(physical.InterfaceLuid, physical.InterfaceIndex, cidr.NetworkIp.ToString(), cidr.PrefixLength, physical.GatewayIp, Metric: 5));
        }

        if (vpn is not null && !string.IsNullOrEmpty(vpnGateway))
        {
            foreach (var cidr in plan.ForceVpnCidrs)
            {
                specs.Add(new RouteSpec(vpn.InterfaceLuid, vpn.InterfaceIndex, cidr.NetworkIp.ToString(), cidr.PrefixLength, vpnGateway, Metric: 5));
            }
        }

        var (added, skipped, failed, lastErr) = _routeManager.AddRoutesBatch(specs);
        sw.Stop();

        var extra = skippedProtected > 0 ? $", защищено VPN: {skippedProtected}" : string.Empty;
        EmitEvent(new MonitorEvent
        {
            Kind = MonitorEventKind.Route,
            Source = "WinAPI (iphlpapi)",
            Action = failed == 0 ? "OK" : "Частично",
            Message = $"Добавлено: {added}, уже было: {skipped}, ошибок: {failed}{extra} (код {lastErr}) за {sw.ElapsedMilliseconds} мс"
        });

        return (plan.BypassCidrs.Count - skippedProtected, vpn is not null ? plan.ForceVpnCidrs.Count : 0);
    }

    private async void OnGameLifecycleChanged(AppRule rule, bool started)
    {
        try
        {
            if (rule.Mode == AppRuleMode.AutoPauseVpn)
            {
                if (started && Snapshot.State == VpnConnectionState.Connected)
                {
                    _pausedByGame = true;
                    Snapshot.ActiveGameOverride = rule.DisplayName.Length > 0 ? rule.DisplayName : rule.ExeName;
                    EmitEvent(new MonitorEvent { Kind = MonitorEventKind.App, Source = rule.ExeName, Action = "Авто-пауза", Message = "Игра запущена — VPN временно отключён" });
                    await DisconnectAsync(keepPausedFlag: true).ConfigureAwait(false);
                }
                else if (!started && _pausedByGame && _activeProfile is not null)
                {
                    _pausedByGame = false;
                    Snapshot.ActiveGameOverride = null;
                    EmitEvent(new MonitorEvent { Kind = MonitorEventKind.App, Source = rule.ExeName, Action = "Возобновление", Message = "Игра закрыта — переподключаем VPN" });
                    await ConnectAsync(_activeProfile).ConfigureAwait(false);
                }
            }
            else if (rule.Mode == AppRuleMode.AutoSwitchToWorkOnly && Snapshot.State == VpnConnectionState.Connected && _activeProfile is not null)
            {
                if (started && !_workOnlyOverrideByGame)
                {
                    _modeBeforeGameOverride = _settings.RoutingMode;
                    _workOnlyOverrideByGame = true;
                    Snapshot.ActiveGameOverride = rule.DisplayName.Length > 0 ? rule.DisplayName : rule.ExeName;
                    _settings.RoutingMode = RoutingMode.VpnOnlySelected;
                    EmitEvent(new MonitorEvent { Kind = MonitorEventKind.App, Source = rule.ExeName, Action = "Режим работы", Message = "Игра запущена — переключено в «Только выбранное через VPN»" });
                    await ConnectAsync(_activeProfile).ConfigureAwait(false);
                }
                else if (!started && _workOnlyOverrideByGame)
                {
                    _workOnlyOverrideByGame = false;
                    Snapshot.ActiveGameOverride = null;
                    if (_modeBeforeGameOverride.HasValue)
                    {
                        _settings.RoutingMode = _modeBeforeGameOverride.Value;
                        _modeBeforeGameOverride = null;
                    }
                    EmitEvent(new MonitorEvent { Kind = MonitorEventKind.App, Source = rule.ExeName, Action = "Возврат режима", Message = "Игра закрыта — возвращаем обычный режим" });
                    await ConnectAsync(_activeProfile).ConfigureAwait(false);
                }
            }
        }
        catch (Exception ex)
        {
            EmitEvent(new MonitorEvent { Kind = MonitorEventKind.Error, Source = rule.ExeName, Action = "Ошибка", Message = ex.Message });
        }
    }

    private void OnTrafficUpdated(long downBps, long upBps, long totalIn, long totalOut)
    {
        Snapshot.DownloadBps = downBps;
        Snapshot.UploadBps = upBps;
        Snapshot.TotalBytesIn = totalIn;
        Snapshot.TotalBytesOut = totalOut;
        RaiseSnapshot();
    }

    private void OnOpenVpnDisconnected(string reason)
    {
        CancelConnectAttempt();
        if (!_isUserDisconnecting && !_pausedByGame && Snapshot.State != VpnConnectionState.Disconnected && Snapshot.State != VpnConnectionState.Disconnecting)
        {
            _dnsProxy.Stop();
            _appTracker.SetTunnelContext(false, null, null);
            _routeManager.RemoveAllManagedRoutes();
            Snapshot.State = VpnConnectionState.Disconnected;
            Snapshot.StatusText = reason;
            RaiseSnapshot();
        }
    }

    private async Task WatchConnectTimeoutAsync(CancellationToken attemptToken, List<string> conflictingVpns)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(40), attemptToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        if (attemptToken.IsCancellationRequested || Snapshot.State != VpnConnectionState.Connecting)
        {
            return;
        }

        await _openVpn.StopAsync().ConfigureAwait(false);
        var stateHint = string.IsNullOrEmpty(_lastOpenVpnState) ? "ожидание старта" : _lastOpenVpnState;
        var conflictHint = conflictingVpns.Count > 0
            ? $" Активен другой VPN ({string.Join(", ", conflictingVpns)}) — отключите его."
            : string.Empty;
        SetError($"Тайм-аут подключения (40 с, этап: {stateHint}).{conflictHint} Подробности: Монитор и openvpn.log.");
    }

    private void CancelConnectAttempt()
    {
        var cts = Interlocked.Exchange(ref _connectAttemptCts, null);
        if (cts is not null)
        {
            try { cts.Cancel(); } catch { }
            cts.Dispose();
        }
    }

    private void SetError(string message)
    {
        Snapshot.State = VpnConnectionState.Error;
        Snapshot.StatusText = message;
        Snapshot.LastError = message;
        EmitEvent(new MonitorEvent { Kind = MonitorEventKind.Error, Source = "SplitVPN", Action = "Ошибка", Message = message });
        RaiseSnapshot();
    }

    private void ResetSessionLog(string profileName, RoutingMode mode, bool localDnsProxy, string physicalAdapter)
    {
        lock (_sessionLogLock)
        {
            try
            {
                Directory.CreateDirectory(_settingsStore.DataDirectory);
                var header = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff}] === Connect: profile='{profileName}', mode={mode}, localDnsProxy={localDnsProxy}, adapter='{physicalAdapter}' ==={Environment.NewLine}";
                File.WriteAllText(_sessionLogPath, header, new System.Text.UTF8Encoding(false));
            }
            catch { }
        }
    }

    private void AppendSessionLog(MonitorEvent evt)
    {
        lock (_sessionLogLock)
        {
            try
            {
                var line = $"[{DateTime.Now:HH:mm:ss.fff}] [{evt.Kind}] {evt.Source} -> {evt.Destination} ({evt.Action}): {evt.Message}{Environment.NewLine}";
                File.AppendAllText(_sessionLogPath, line, new System.Text.UTF8Encoding(false));
            }
            catch { }
        }
    }

    private void EmitEvent(MonitorEvent evt)
    {
        AppendSessionLog(evt);
        EventLogged?.Invoke(evt);
    }
    private void RaiseSnapshot() => SnapshotChanged?.Invoke(Snapshot);

    public void Dispose()
    {
        CancelConnectAttempt();
        _appTracker.Dispose();
        _dnsProxy.Dispose();
        _routeManager.RemoveAllManagedRoutes();
        _openVpn.Dispose();
    }
}
