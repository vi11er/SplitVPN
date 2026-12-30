using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using SplitVPN.Core.Models;

namespace SplitVPN.Core.Networking;

public sealed class LocalDnsProxy : IDisposable
{
    private const IOControlCode SioUdpConnReset = (IOControlCode)(-1744830452);

    private readonly WinIpRouteManager _routeManager;
    private readonly Action<MonitorEvent> _emitEvent;
    private readonly Action<int> _onDynamicRouteAdded;

    private UdpClient? _listener;
    private CancellationTokenSource? _cts;
    private Task? _listenTask;

    private DomainMatcher _matcher = new(DefaultPresets.CreateDefaultSettings());
    private List<IPEndPoint> _upstreamServers = [new(IPAddress.Parse("1.1.1.1"), 53)];
    private List<IPEndPoint> _physicalUpstreams = [];
    private List<string> _savedVpnUpstreamStrings = [];
    private PhysicalAdapterInfo? _physicalAdapter;
    private VpnAdapterInfo? _vpnAdapter;
    private string? _vpnGateway;
    private RoutingMode _routingMode = RoutingMode.BypassSelected;
    private bool _suppressIpv6Leak = true;
    private string? _remoteServerIp;
    private uint? _dnsModifiedAdapterIndex;
    private readonly ConcurrentDictionary<string, byte> _injectedIps = new();

    public bool IsRunning { get; private set; }
    public string StatusMessage { get; private set; } = "Остановлен";
    public int DynamicRoutesInjected => _injectedIps.Count;

    public LocalDnsProxy(
        WinIpRouteManager routeManager,
        Action<MonitorEvent> emitEvent,
        Action<int> onDynamicRouteAdded)
    {
        _routeManager = routeManager;
        _emitEvent = emitEvent;
        _onDynamicRouteAdded = onDynamicRouteAdded;
    }

    public bool Start(
        AppSettings settings,
        PhysicalAdapterInfo physicalAdapter,
        VpnAdapterInfo vpnAdapter,
        string vpnGateway,
        string? remoteServerIp,
        IEnumerable<string> upstreamDnsServers)
    {
        Stop();

        _matcher = new DomainMatcher(settings);
        _physicalAdapter = physicalAdapter;
        _vpnAdapter = vpnAdapter;
        _vpnGateway = vpnGateway;
        _routingMode = settings.RoutingMode;
        _suppressIpv6Leak = settings.SuppressIpv6Leak;
        _remoteServerIp = remoteServerIp;
        _injectedIps.Clear();

        var vpnDnsList = upstreamDnsServers
            .Select(s => IPAddress.TryParse(s, out var ip) ? ip : null)
            .Where(ip => ip is not null && !IPAddress.IsLoopback(ip))
            .Cast<IPAddress>()
            .Distinct()
            .ToList();

        _savedVpnUpstreamStrings = vpnDnsList.Select(ip => ip.ToString()).ToList();

        var fallbackDns = IPAddress.TryParse(settings.FallbackDnsServer, out var fbIp) ? fbIp : IPAddress.Parse("1.1.1.1");
        if (!vpnDnsList.Contains(fallbackDns))
        {
            vpnDnsList.Add(fallbackDns);
        }

        _upstreamServers = vpnDnsList.Select(ip => new IPEndPoint(ip, 53)).ToList();
        _physicalUpstreams = DetectPhysicalDnsServers(physicalAdapter.InterfaceIndex);

        try
        {
            _listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, 53));
            _listener.Client.ReceiveBufferSize = 1024 * 1024;
            DisableUdpConnReset(_listener);
        }
        catch (SocketException ex)
        {
            IsRunning = false;
            StatusMessage = $"Порт 53 занят (fallback режим): {ex.SocketErrorCode}";
            _emitEvent(new MonitorEvent
            {
                Kind = MonitorEventKind.Dns,
                Source = "DNS-прокси",
                Destination = "127.0.0.1:53",
                Action = "Fallback",
                Message = StatusMessage
            });
            return false;
        }

        // Only point the OpenVPN virtual adapter's DNS to 127.0.0.1 — NEVER modify the physical adapter!
        if (!SetAdapterDnsToLocalhost(vpnAdapter.InterfaceIndex))
        {
            _listener.Dispose();
            _listener = null;
            IsRunning = false;
            StatusMessage = $"Не удалось назначить DNS 127.0.0.1 на адаптер '{vpnAdapter.InterfaceName}' (ifIndex {vpnAdapter.InterfaceIndex})";
            _emitEvent(new MonitorEvent
            {
                Kind = MonitorEventKind.Error,
                Source = "DNS-прокси",
                Destination = vpnAdapter.InterfaceName,
                Action = "Ошибка",
                Message = StatusMessage
            });
            return false;
        }

        FlushWindowsDnsCache();

        _dnsModifiedAdapterIndex = vpnAdapter.InterfaceIndex;
        _cts = new CancellationTokenSource();
        IsRunning = true;
        _listenTask = Task.Run(() => ListenLoopAsync(_cts.Token));

        if (!RunLoopbackSelfTest(53, timeoutMs: 2500))
        {
            StopListenerOnly();
            RestoreAdapterDnsToUpstreams(vpnAdapter.InterfaceIndex, _savedVpnUpstreamStrings);
            FlushWindowsDnsCache();
            _dnsModifiedAdapterIndex = null;
            IsRunning = false;
            StatusMessage = "Самопроверка 127.0.0.1:53 не прошла — используется DNS VPN";
            _emitEvent(new MonitorEvent
            {
                Kind = MonitorEventKind.Error,
                Source = "DNS-прокси",
                Destination = "127.0.0.1:53",
                Action = "Fallback",
                Message = $"{StatusMessage} ({string.Join(", ", _savedVpnUpstreamStrings)})"
            });
            return false;
        }

        var physInfo = _physicalUpstreams.Count > 0
            ? $"; LAN: {string.Join(", ", _physicalUpstreams.Select(u => u.Address))}"
            : string.Empty;
        StatusMessage = $"Активен на 127.0.0.1:53 (VPN: {string.Join(", ", _upstreamServers.Select(u => u.Address))}{physInfo})";

        _emitEvent(new MonitorEvent
        {
            Kind = MonitorEventKind.Dns,
            Source = "DNS-прокси",
            Destination = "127.0.0.1:53",
            Action = "Проверка OK",
            Message = "Самопроверка 127.0.0.1:53 пройдена"
        });

        _emitEvent(new MonitorEvent
        {
            Kind = MonitorEventKind.Dns,
            Source = vpnAdapter.InterfaceName,
            Destination = "127.0.0.1:53",
            Action = "Запущен",
            Message = StatusMessage
        });

        return true;
    }

    internal bool StartForTesting(AppSettings settings, IPEndPoint upstream, int listenPort, out int boundPort)
    {
        Stop();

        _matcher = new DomainMatcher(settings);
        _physicalAdapter = null;
        _vpnAdapter = null;
        _vpnGateway = null;
        _routingMode = settings.RoutingMode;
        _suppressIpv6Leak = settings.SuppressIpv6Leak;
        _remoteServerIp = null;
        _physicalUpstreams = [];
        _upstreamServers = [upstream];
        _injectedIps.Clear();

        _listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, listenPort));
        DisableUdpConnReset(_listener);
        boundPort = ((IPEndPoint)_listener.Client.LocalEndPoint!).Port;

        _cts = new CancellationTokenSource();
        IsRunning = true;
        StatusMessage = $"Test listener on 127.0.0.1:{boundPort}";
        _listenTask = Task.Run(() => ListenLoopAsync(_cts.Token));
        return true;
    }

    public void UpdateRules(AppSettings settings)
    {
        _matcher = new DomainMatcher(settings);
        _routingMode = settings.RoutingMode;
        _suppressIpv6Leak = settings.SuppressIpv6Leak;
    }

    public void Stop()
    {
        StopListenerOnly();

        if (_dnsModifiedAdapterIndex.HasValue)
        {
            RestoreAdapterDns(_dnsModifiedAdapterIndex.Value);
            _dnsModifiedAdapterIndex = null;
        }

        IsRunning = false;
        StatusMessage = "Остановлен";
    }

    private void StopListenerOnly()
    {
        if (_cts is not null)
        {
            try { _cts.Cancel(); } catch { }
            _cts.Dispose();
            _cts = null;
        }

        if (_listener is not null)
        {
            try { _listener.Close(); } catch { }
            try { _listener.Dispose(); } catch { }
            _listener = null;
        }

        if (_listenTask is not null)
        {
            try { _listenTask.Wait(TimeSpan.FromSeconds(1)); } catch { }
            _listenTask = null;
        }
    }

    private async Task ListenLoopAsync(CancellationToken ct)
    {
        var listener = _listener;
        if (listener is null)
        {
            return;
        }

        while (!ct.IsCancellationRequested)
        {
            try
            {
                var received = await listener.ReceiveAsync(ct).ConfigureAwait(false);
                _ = Task.Run(() => HandleQueryAsync(listener, received.Buffer, received.RemoteEndPoint, ct), ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
                // Continue listening after transient socket error
            }
        }
    }

    private async Task HandleQueryAsync(UdpClient listener, byte[] queryPacket, IPEndPoint clientEp, CancellationToken ct)
    {
        if (!DnsPacketCodec.TryParseQuery(queryPacket, out _, out var qname, out var qtype))
        {
            return;
        }

        var match = _matcher.Match(qname);

        // Suppress AAAA responses for VPN-routed domains when IPv6 leak protection is enabled
        if (_suppressIpv6Leak && qtype == DnsPacketCodec.TypeAAAA)
        {
            bool goesViaVpn = match?.Action == RuleAction.ForceVpn ||
                              (_routingMode == RoutingMode.BypassSelected && match is null);
            if (goesViaVpn)
            {
                var emptyResp = DnsPacketCodec.BuildEmptyNoErrorResponse(queryPacket);
                if (emptyResp.Length > 0)
                {
                    try { await listener.SendAsync(emptyResp, emptyResp.Length, clientEp).ConfigureAwait(false); } catch { }
                }
                return;
            }
        }

        var upstreamOrder = match?.Action == RuleAction.Bypass && _physicalUpstreams.Count > 0
            ? _physicalUpstreams.Concat(_upstreamServers.Where(u => !_physicalUpstreams.Contains(u))).ToList()
            : _upstreamServers;

        byte[]? response = null;
        foreach (var upstream in upstreamOrder)
        {
            response = await ForwardUdpAsync(queryPacket, upstream, ct).ConfigureAwait(false);
            if (response is not null)
            {
                break;
            }
        }

        if (response is null)
        {
            return;
        }

        // Inject /32 routes BEFORE replying to client so the very first TCP/UDP packet uses the right gateway
        if (match is not null && qtype == DnsPacketCodec.TypeA)
        {
            var ips = DnsPacketCodec.ExtractIpv4Answers(response);
            foreach (var ip in ips)
            {
                if (ip.Equals(IPAddress.Loopback) ||
                    ip.ToString() == _remoteServerIp ||
                    !CidrAggregator.TryToHostOrderUInt32(ip, out var hostVal) ||
                    CidrAggregator.IsPrivateOrReserved(hostVal))
                {
                    continue;
                }

                var ipText = ip.ToString();
                if (match.Action == RuleAction.Bypass && _physicalAdapter is not null)
                {
                    var spec = new RouteSpec(_physicalAdapter.InterfaceLuid, _physicalAdapter.InterfaceIndex, ipText, 32, _physicalAdapter.GatewayIp, Metric: 5);
                    bool added = _routeManager.AddSingleRoute(spec);
                    if (added || _injectedIps.TryAdd(ipText, 0))
                    {
                        _injectedIps.TryAdd(ipText, 0);
                        _onDynamicRouteAdded(_injectedIps.Count);
                        _emitEvent(new MonitorEvent
                        {
                            Kind = MonitorEventKind.Dns,
                            Source = qname,
                            Destination = ipText,
                            Action = "Мимо VPN",
                            Message = $"Правило '{match.MatchedPattern}' ({match.Category})"
                        });
                    }
                }
                else if (match.Action == RuleAction.ForceVpn && _vpnAdapter is not null && !string.IsNullOrEmpty(_vpnGateway))
                {
                    var spec = new RouteSpec(_vpnAdapter.InterfaceLuid, _vpnAdapter.InterfaceIndex, ipText, 32, _vpnGateway, Metric: 5);
                    bool added = _routeManager.AddSingleRoute(spec);
                    if (added || _injectedIps.TryAdd(ipText, 0))
                    {
                        _injectedIps.TryAdd(ipText, 0);
                        _onDynamicRouteAdded(_injectedIps.Count);
                        _emitEvent(new MonitorEvent
                        {
                            Kind = MonitorEventKind.Dns,
                            Source = qname,
                            Destination = ipText,
                            Action = "Через VPN",
                            Message = $"Правило '{match.MatchedPattern}' ({match.Category})"
                        });
                    }
                }
            }
        }

        try
        {
            await listener.SendAsync(response, response.Length, clientEp).ConfigureAwait(false);
        }
        catch
        {
            // Client socket may have closed
        }
    }

    private static List<IPEndPoint> DetectPhysicalDnsServers(uint physicalInterfaceIndex)
    {
        var result = new List<IPEndPoint>();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            try
            {
                var props = ni.GetIPProperties();
                var v4Props = props.GetIPv4Properties();
                if (v4Props is null || (uint)v4Props.Index != physicalInterfaceIndex)
                {
                    continue;
                }

                foreach (var dns in props.DnsAddresses)
                {
                    if (dns.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(dns))
                    {
                        var ep = new IPEndPoint(dns, 53);
                        if (!result.Contains(ep))
                        {
                            result.Add(ep);
                        }
                    }
                }
                break;
            }
            catch
            {
                // Skip unreadable interface
            }
        }
        return result;
    }

    private static bool RunLoopbackSelfTest(int port, int timeoutMs = 2500)
    {
        // Retry up to 3 times because OpenVPN DCO may take ~1-2s after CONNECTED before forwarding UDP on tunnel
        int[] retryDelaysMs = [0, 900, 1400];
        for (int attempt = 0; attempt < retryDelaysMs.Length; attempt++)
        {
            if (retryDelaysMs[attempt] > 0)
            {
                Thread.Sleep(retryDelaysMs[attempt]);
            }

            try
            {
                ushort txId = (ushort)(0x5153 + attempt);
                var query = DnsPacketCodec.BuildAQuery("cloudflare.com", txId);
                using var client = new UdpClient();
                DisableUdpConnReset(client);
                client.Client.ReceiveTimeout = timeoutMs;
                client.Send(query, query.Length, new IPEndPoint(IPAddress.Loopback, port));

                IPEndPoint? remote = null;
                var resp = client.Receive(ref remote);
                if (resp.Length >= 12 &&
                    resp[0] == (byte)(txId >> 8) &&
                    resp[1] == (byte)(txId & 0xFF) &&
                    (resp[2] & 0x80) != 0)
                {
                    return true;
                }
            }
            catch
            {
                // Try next attempt
            }
        }

        return false;
    }

    private static void DisableUdpConnReset(UdpClient client)
    {
        try
        {
            client.Client.IOControl(SioUdpConnReset, [0, 0, 0, 0], null);
        }
        catch
        {
            // Non-fatal on environments that ignore SIO_UDP_CONNRESET
        }
    }

    private static async Task<byte[]?> ForwardUdpAsync(byte[] query, IPEndPoint upstream, CancellationToken ct)
    {
        using var client = new UdpClient();
        DisableUdpConnReset(client);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromMilliseconds(1500));

        try
        {
            await client.SendAsync(query, query.Length, upstream).ConfigureAwait(false);
            var resp = await client.ReceiveAsync(timeoutCts.Token).ConfigureAwait(false);
            return resp.Buffer;
        }
        catch
        {
            return null;
        }
    }

    private static bool SetAdapterDnsToLocalhost(uint adapterIndex)
    {
        var exitCode = RunNetsh($"interface ipv4 set dnsservers name={adapterIndex} static 127.0.0.1 primary validate=no");
        return exitCode == 0;
    }

    private static void RestoreAdapterDns(uint adapterIndex)
    {
        RunNetsh($"interface ipv4 set dnsservers name={adapterIndex} source=dhcp");
    }

    private static void RestoreAdapterDnsToUpstreams(uint adapterIndex, IReadOnlyList<string> dnsServers)
    {
        if (dnsServers.Count == 0)
        {
            RestoreAdapterDns(adapterIndex);
            return;
        }

        RunNetsh($"interface ipv4 set dnsservers name={adapterIndex} static {dnsServers[0]} primary validate=no");
        for (int i = 1; i < dnsServers.Count; i++)
        {
            RunNetsh($"interface ipv4 add dnsservers name={adapterIndex} address={dnsServers[i]} validate=no");
        }
    }

    private static void FlushWindowsDnsCache()
    {
        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = "ipconfig.exe",
                Arguments = "/flushdns",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            proc?.WaitForExit(3000);
        }
        catch
        {
            // Non-fatal
        }
    }

    private static int RunNetsh(string args)
    {
        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = "netsh.exe",
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            if (proc is null)
            {
                return -1;
            }
            proc.WaitForExit(5000);
            return proc.ExitCode;
        }
        catch
        {
            return -1;
        }
    }

    public void Dispose()
    {
        Stop();
    }
}
