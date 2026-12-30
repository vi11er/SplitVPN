using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using SplitVPN.Core.Models;

namespace SplitVPN.Core.Networking;

public sealed class ProcessConnectionTracker : IDisposable
{
    private const int AfInet = 2;
    private const int TcpTableOwnerPidConnections = 4;

    private readonly WinIpRouteManager _routeManager;
    private readonly Action<MonitorEvent> _emitEvent;
    private readonly Action<int> _onTrackedRouteCountChanged;
    private readonly Action<AppRule, bool> _onGameLifecycleChanged;

    private Timer? _timer;
    private AppSettings _settings = DefaultPresets.CreateDefaultSettings();
    private PhysicalAdapterInfo? _physicalAdapter;
    private string? _remoteServerIp;
    private bool _vpnConnected;
    private int _isPolling;

    private readonly HashSet<string> _activeOverrideProcesses = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _trackedIps = new();

    public int TrackedRouteCount => _trackedIps.Count;
    public bool IsTimerActive => _timer is not null;

    public ProcessConnectionTracker(
        WinIpRouteManager routeManager,
        Action<MonitorEvent> emitEvent,
        Action<int> onTrackedRouteCountChanged,
        Action<AppRule, bool> onGameLifecycleChanged)
    {
        _routeManager = routeManager;
        _emitEvent = emitEvent;
        _onTrackedRouteCountChanged = onTrackedRouteCountChanged;
        _onGameLifecycleChanged = onGameLifecycleChanged;
    }

    public void Start(AppSettings settings)
    {
        _settings = settings;
        SyncTimerState();
    }

    public void UpdateSettings(AppSettings settings)
    {
        _settings = settings;
        SyncTimerState();
    }

    private void SyncTimerState()
    {
        bool hasEnabledRules = _settings.AppRules.Any(r => r.Enabled && !string.IsNullOrWhiteSpace(r.ExeName));
        if (hasEnabledRules)
        {
            _timer ??= new Timer(_ => PollSafe(), null, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(2));
        }
        else if (_timer is not null)
        {
            _timer.Dispose();
            _timer = null;
            _activeOverrideProcesses.Clear();
        }
    }

    public void SetTunnelContext(bool connected, PhysicalAdapterInfo? physicalAdapter, string? remoteServerIp)
    {
        _vpnConnected = connected;
        _physicalAdapter = physicalAdapter;
        _remoteServerIp = remoteServerIp;
        if (!connected)
        {
            _trackedIps.Clear();
            _onTrackedRouteCountChanged(0);
        }
    }

    public void Stop()
    {
        _timer?.Dispose();
        _timer = null;
        _activeOverrideProcesses.Clear();
        _trackedIps.Clear();
    }

    private void PollSafe()
    {
        if (Interlocked.Exchange(ref _isPolling, 1) == 1)
        {
            return;
        }

        try
        {
            var enabledRules = _settings.AppRules.Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.ExeName)).ToList();
            if (enabledRules.Count == 0)
            {
                return;
            }

            var ruleByExe = new Dictionary<string, AppRule>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in enabledRules)
            {
                var exeKey = NormalizeExeName(r.ExeName);
                ruleByExe[exeKey] = r;
            }

            var runningPidsByRule = new Dictionary<int, AppRule>();
            var runningOverrideNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    var key = NormalizeExeName(proc.ProcessName);
                    if (ruleByExe.TryGetValue(key, out var rule))
                    {
                        runningPidsByRule[proc.Id] = rule;
                        if (rule.Mode is AppRuleMode.AutoPauseVpn or AppRuleMode.AutoSwitchToWorkOnly)
                        {
                            runningOverrideNames.Add(key);
                            if (_activeOverrideProcesses.Add(key))
                            {
                                _onGameLifecycleChanged(rule, true);
                            }
                        }
                    }
                }
                catch { }
                finally
                {
                    proc.Dispose();
                }
            }

            // Detect exited override processes
            foreach (var prev in _activeOverrideProcesses.ToList())
            {
                if (!runningOverrideNames.Contains(prev))
                {
                    _activeOverrideProcesses.Remove(prev);
                    if (ruleByExe.TryGetValue(prev, out var rule))
                    {
                        _onGameLifecycleChanged(rule, false);
                    }
                }
            }

            // Track remote IPv4 endpoints for running TrackAndBypassIps processes
            if (_vpnConnected && _physicalAdapter is not null && runningPidsByRule.Count > 0)
            {
                var connections = GetTcpConnections();
                foreach (var conn in connections)
                {
                    if (!runningPidsByRule.TryGetValue(conn.Pid, out var rule) ||
                        rule.Mode != AppRuleMode.TrackAndBypassIps)
                    {
                        continue;
                    }

                    var ipText = conn.RemoteIp.ToString();
                    if (ipText == _remoteServerIp ||
                        !CidrAggregator.TryToHostOrderUInt32(conn.RemoteIp, out var hostOrder) ||
                        CidrAggregator.IsPrivateOrReserved(hostOrder))
                    {
                        continue;
                    }

                    var spec = new RouteSpec(
                        _physicalAdapter.InterfaceLuid,
                        _physicalAdapter.InterfaceIndex,
                        ipText,
                        32,
                        _physicalAdapter.GatewayIp,
                        Metric: 5);

                    if (_routeManager.AddSingleRoute(spec))
                    {
                        _trackedIps.TryAdd(ipText, 0);
                        _onTrackedRouteCountChanged(_trackedIps.Count);
                        _emitEvent(new MonitorEvent
                        {
                            Kind = MonitorEventKind.App,
                            Source = rule.ExeName,
                            Destination = ipText,
                            Action = "Мимо VPN",
                            Message = $"Отслежено TCP-соединение (PID {conn.Pid})"
                        });
                    }
                }
            }
        }
        catch
        {
            // Keep polling loop resilient
        }
        finally
        {
            Interlocked.Exchange(ref _isPolling, 0);
        }
    }

    private static string NormalizeExeName(string name)
    {
        var file = Path.GetFileName(name.Trim());
        return file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? file[..^4] : file;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public int OwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    private static List<(int Pid, IPAddress RemoteIp)> GetTcpConnections()
    {
        var result = new List<(int, IPAddress)>();
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, AfInet, TcpTableOwnerPidConnections, 0);
        if (size <= 0)
        {
            return result;
        }

        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buffer, ref size, false, AfInet, TcpTableOwnerPidConnections, 0) != 0)
            {
                return result;
            }

            int numEntries = Marshal.ReadInt32(buffer);
            IntPtr rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

            for (int i = 0; i < numEntries; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);

                if (row.RemoteAddr == 0)
                {
                    continue;
                }

                result.Add((row.OwningPid, new IPAddress(row.RemoteAddr)));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return result;
    }

    public void Dispose()
    {
        Stop();
    }
}
