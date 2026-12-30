using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using SplitVPN.Core.Models;

namespace SplitVPN.Core.Networking;

public sealed record OpenVpnConnectedArgs(
    string TunnelIp,
    string RemoteServerIp,
    string VpnGateway,
    List<string> PushedDnsServers);

public sealed class OpenVpnProcessManager : IDisposable
{
    private readonly Action<MonitorEvent> _emitEvent;
    private readonly string? _logFilePath;
    private readonly object _logLock = new();
    private readonly Dictionary<string, DateTime> _recentMessages = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _cmdLock = new(1, 1);

    private Process? _process;
    private TcpClient? _mgmtClient;
    private StreamWriter? _mgmtWriter;
    private CancellationTokenSource? _cts;
    private Task? _readerTask;
    private volatile TaskCompletionSource<string>? _pendingReply;
    private TaskCompletionSource<bool>? _bannerTcs;
    private volatile bool _handshakeCompleted;
    private int _authInFlight;
    private int _authFailedNotified;
    private int _stopping;
    private int _disconnectNotified;
    private string? _lastErrorLine;

    private string? _pendingUsername;
    private string? _pendingPassword;
    private string _lastTunnelIp = string.Empty;
    private string _lastRemoteIp = string.Empty;
    private string _lastVpnGateway = string.Empty;
    private List<string> _pushedDnsServers = new();
    private long _prevBytesIn;
    private long _prevBytesOut;
    private DateTime _prevByteSampleUtc = DateTime.UtcNow;

    public event Action<OpenVpnConnectedArgs>? TunnelConnected;
    public event Action<string>? StateChanged;
    public event Action<long, long, long, long>? TrafficUpdated;
    public event Action<string>? AuthFailed;
    public event Action<string>? Disconnected;

    public bool IsRunning => _process is { HasExited: false };

    public OpenVpnProcessManager(Action<MonitorEvent> emitEvent, string? logFilePath = null)
    {
        _emitEvent = emitEvent;
        _logFilePath = logFilePath;
    }

    public async Task StartAsync(
        string openVpnExePath,
        string runtimeConfigPath,
        int managementPort,
        string? username,
        string? password,
        CancellationToken ct = default)
    {
        await StopAsync().ConfigureAwait(false);

        ResetSessionState();
        ResetLogFile();

        _cts = new CancellationTokenSource();

        var psi = new ProcessStartInfo
        {
            FileName = openVpnExePath,
            Arguments = $"--config \"{runtimeConfigPath}\"",
            WorkingDirectory = Path.GetDirectoryName(runtimeConfigPath) ?? AppContext.BaseDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        var process = Process.Start(psi) ?? throw new InvalidOperationException("Не удалось запустить openvpn.exe");
        _process = process;
        process.EnableRaisingEvents = true;
        process.OutputDataReceived += (_, e) =>
        {
            if (!string.IsNullOrWhiteSpace(e.Data))
            {
                InspectOpenVpnLine(e.Data);
            }
        };
        process.ErrorDataReceived += (_, e) =>
        {
            if (!string.IsNullOrWhiteSpace(e.Data))
            {
                CaptureErrorLine(e.Data);
                WriteLogLine($"[STDERR] {e.Data}");
                _emitEvent(new MonitorEvent { Kind = MonitorEventKind.Error, Source = "openvpn.exe", Action = "STDERR", Message = e.Data });
            }
        };
        process.Exited += (_, _) => OnProcessExited(process);
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        try
        {
            await ConnectManagementSessionAsync(managementPort, username, password, process, ct).ConfigureAwait(false);
        }
        catch
        {
            await StopAsync().ConfigureAwait(false);
            throw;
        }
    }

    internal async Task ConnectManagementSessionAsync(
        int managementPort,
        string? username,
        string? password,
        Process? process,
        CancellationToken ct = default)
    {
        if (process is null)
        {
            ResetSessionState();
            ResetLogFile();
            _cts?.Dispose();
            _cts = new CancellationTokenSource();
        }

        _pendingUsername = username;
        _pendingPassword = password;
        _handshakeCompleted = false;
        _bannerTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        _mgmtClient = await ConnectManagementAsync(managementPort, process, ct).ConfigureAwait(false);
        var stream = _mgmtClient.GetStream();
        _mgmtWriter = new StreamWriter(stream, new UTF8Encoding(false)) { AutoFlush = true, NewLine = "\r\n" };

        // Start reading BEFORE sending any command so synchronous replies and >INFO: are captured.
        _readerTask = Task.Run(() => ReadManagementLoopAsync(stream, _cts!.Token));

        try
        {
            await _bannerTcs.Task.WaitAsync(TimeSpan.FromMilliseconds(800), ct).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // Continue even if a server/mock does not emit >INFO: promptly.
        }

        // OpenVPN 2.7.x on Windows drops/corrupts pipelined management commands:
        // send strictly one command at a time and await its reply before the next.
        await SendCommandAsync("version 6", ct).ConfigureAwait(false);
        await SendCommandAsync("state on", ct).ConfigureAwait(false);
        await SendCommandAsync("log on", ct).ConfigureAwait(false);
        await SendCommandAsync("bytecount 1", ct).ConfigureAwait(false);
        await SendCommandAsync("hold off", ct).ConfigureAwait(false);
        await SendCommandAsync("hold release", ct).ConfigureAwait(false);

        _handshakeCompleted = true;
    }

    public async Task StopAsync()
    {
        Interlocked.Exchange(ref _stopping, 1);

        if (_mgmtWriter is not null && _pendingReply is null)
        {
            try
            {
                await SendCommandAsync("signal SIGTERM", CancellationToken.None, timeoutMs: 1200).ConfigureAwait(false);
            }
            catch { }
        }

        var proc = _process;
        _process = null;
        if (proc is not null)
        {
            try
            {
                if (!proc.HasExited)
                {
                    using var waitCts = new CancellationTokenSource(TimeSpan.FromSeconds(4));
                    try
                    {
                        await proc.WaitForExitAsync(waitCts.Token).ConfigureAwait(false);
                    }
                    catch
                    {
                        proc.Kill(entireProcessTree: true);
                    }
                }
            }
            catch { }

            try { proc.Dispose(); } catch { }
        }

        if (_cts is not null)
        {
            try { _cts.Cancel(); } catch { }
        }

        var pending = Interlocked.Exchange(ref _pendingReply, null);
        pending?.TrySetCanceled();

        if (_mgmtWriter is not null)
        {
            try { _mgmtWriter.Dispose(); } catch { }
            _mgmtWriter = null;
        }

        if (_mgmtClient is not null)
        {
            try { _mgmtClient.Dispose(); } catch { }
            _mgmtClient = null;
        }

        if (_readerTask is not null)
        {
            try { await _readerTask.ConfigureAwait(false); } catch { }
            _readerTask = null;
        }

        if (_cts is not null)
        {
            _cts.Dispose();
            _cts = null;
        }

        _pendingUsername = null;
        _pendingPassword = null;
        _handshakeCompleted = false;
    }

    public static int FindFreeTcpPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private void ResetSessionState()
    {
        Interlocked.Exchange(ref _stopping, 0);
        Interlocked.Exchange(ref _disconnectNotified, 0);
        Interlocked.Exchange(ref _authInFlight, 0);
        Interlocked.Exchange(ref _authFailedNotified, 0);
        _handshakeCompleted = false;
        _pendingReply = null;
        _bannerTcs = null;
        _lastErrorLine = null;
        _lastTunnelIp = string.Empty;
        _lastRemoteIp = string.Empty;
        _lastVpnGateway = string.Empty;
        _pushedDnsServers = new List<string>();
        _prevBytesIn = 0;
        _prevBytesOut = 0;
        _prevByteSampleUtc = DateTime.UtcNow;
        lock (_logLock)
        {
            _recentMessages.Clear();
        }
    }

    private void ResetLogFile()
    {
        if (string.IsNullOrWhiteSpace(_logFilePath))
        {
            return;
        }

        lock (_logLock)
        {
            try
            {
                var dir = Path.GetDirectoryName(_logFilePath);
                if (!string.IsNullOrEmpty(dir))
                {
                    Directory.CreateDirectory(dir);
                }
                File.WriteAllText(_logFilePath, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff}] === SplitVPN OpenVPN session started ==={Environment.NewLine}", new UTF8Encoding(false));
            }
            catch { }
        }
    }

    private void WriteLogLine(string line)
    {
        if (string.IsNullOrWhiteSpace(_logFilePath))
        {
            return;
        }

        lock (_logLock)
        {
            try
            {
                File.AppendAllText(_logFilePath, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff}] {MaskSensitiveText(line)}{Environment.NewLine}", new UTF8Encoding(false));
            }
            catch { }
        }
    }

    private static string MaskSensitiveText(string text)
    {
        return Regex.Replace(
            text,
            @"(password\s+""[^""]+""\s+)""(?:\\.|[^""])*""",
            "$1[***]",
            RegexOptions.IgnoreCase);
    }

    private void CaptureErrorLine(string text)
    {
        if (!string.IsNullOrWhiteSpace(text))
        {
            _lastErrorLine = text.Trim();
        }
    }

    private void OnProcessExited(Process process)
    {
        int exitCode = -1;
        try { exitCode = process.ExitCode; } catch { }

        WriteLogLine($"[PROCESS] openvpn.exe exited with code {exitCode}");
        if (Volatile.Read(ref _stopping) == 1)
        {
            return;
        }

        var detail = string.IsNullOrWhiteSpace(_lastErrorLine) ? string.Empty : $": {_lastErrorLine}";
        NotifyDisconnectedOnce($"OpenVPN завершился (код {exitCode}){detail}");
    }

    private void NotifyAuthFailedOnce(string message)
    {
        if (Interlocked.Exchange(ref _authFailedNotified, 1) == 0)
        {
            AuthFailed?.Invoke(message);
        }
    }

    private void NotifyDisconnectedOnce(string reason)
    {
        if (Volatile.Read(ref _stopping) == 1)
        {
            return;
        }

        if (Interlocked.Exchange(ref _disconnectNotified, 1) == 0)
        {
            Disconnected?.Invoke(reason);
        }
    }

    private async Task<TcpClient> ConnectManagementAsync(int port, Process? process, CancellationToken ct)
    {
        var deadline = DateTime.UtcNow.AddSeconds(10);
        Exception? lastErr = null;
        while (DateTime.UtcNow < deadline && !ct.IsCancellationRequested)
        {
            if (process is { HasExited: true })
            {
                int exitCode = -1;
                try { exitCode = process.ExitCode; } catch { }
                var errorSuffix = string.IsNullOrWhiteSpace(_lastErrorLine) ? string.Empty : $": {_lastErrorLine}";
                throw new InvalidOperationException($"openvpn.exe завершился сразу после запуска (код {exitCode}){errorSuffix}");
            }

            var client = new TcpClient();
            try
            {
                await client.ConnectAsync(IPAddress.Loopback, port, ct).ConfigureAwait(false);
                return client;
            }
            catch (Exception ex)
            {
                client.Dispose();
                lastErr = ex;
                await Task.Delay(150, ct).ConfigureAwait(false);
            }
        }
        ct.ThrowIfCancellationRequested();
        throw new TimeoutException($"Не удалось подключиться к management-порту OpenVPN ({port}): {lastErr?.Message}");
    }

    private async Task<string> SendCommandAsync(string command, CancellationToken ct, int timeoutMs = 5000)
    {
        await _cmdLock.WaitAsync(ct).ConfigureAwait(false);
        TaskCompletionSource<string>? tcs = null;
        try
        {
            var writer = _mgmtWriter ?? throw new InvalidOperationException("Management-канал OpenVPN не открыт");
            tcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            _pendingReply = tcs;

            WriteLogLine($"[MGMT >>] {command}");
            await writer.WriteLineAsync(command).ConfigureAwait(false);

            var reply = await tcs.Task.WaitAsync(TimeSpan.FromMilliseconds(timeoutMs), ct).ConfigureAwait(false);
            WriteLogLine($"[MGMT <<] {reply}");
            return reply;
        }
        finally
        {
            if (tcs is not null)
            {
                Interlocked.CompareExchange(ref _pendingReply, null, tcs);
            }
            _cmdLock.Release();
        }
    }

    private async Task SendAuthCredentialsAsync(CancellationToken ct)
    {
        try
        {
            var u = EscapeMgmt(_pendingUsername ?? string.Empty);
            var p = EscapeMgmt(_pendingPassword ?? string.Empty);
            await SendCommandAsync($"username \"Auth\" \"{u}\"", ct).ConfigureAwait(false);
            await SendCommandAsync($"password \"Auth\" \"{p}\"", ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            CaptureErrorLine(ex.Message);
            WriteLogLine($"[MGMT ERR] Auth send failed: {ex.Message}");
            _emitEvent(new MonitorEvent { Kind = MonitorEventKind.Error, Source = "OpenVPN", Action = "Ошибка входа", Message = ex.Message });
        }
        finally
        {
            Interlocked.Exchange(ref _authInFlight, 0);
        }
    }

    private async Task ReleaseHoldAsync(CancellationToken ct)
    {
        try
        {
            await SendCommandAsync("hold off", ct).ConfigureAwait(false);
            await SendCommandAsync("hold release", ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            WriteLogLine($"[MGMT ERR] Hold release failed: {ex.Message}");
        }
    }

    private async Task ReadManagementLoopAsync(NetworkStream stream, CancellationToken ct)
    {
        using var reader = new StreamReader(stream, Encoding.UTF8);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (line is null)
                {
                    break;
                }

                HandleManagementLine(line);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            if (Volatile.Read(ref _stopping) == 0)
            {
                CaptureErrorLine(ex.Message);
                WriteLogLine($"[MGMT ERR] {ex.Message}");
                _emitEvent(new MonitorEvent { Kind = MonitorEventKind.Error, Source = "OpenVPN", Action = "Отключение", Message = ex.Message });
            }
        }
        finally
        {
            var pending = Interlocked.Exchange(ref _pendingReply, null);
            pending?.TrySetCanceled();
            var reason = string.IsNullOrWhiteSpace(_lastErrorLine) ? "Туннель остановлен" : $"Туннель остановлен: {_lastErrorLine}";
            NotifyDisconnectedOnce(reason);
        }
    }

    private void HandleManagementLine(string line)
    {
        // Complete synchronous command replies immediately without blocking the reader loop.
        if (line.StartsWith("SUCCESS:", StringComparison.OrdinalIgnoreCase) ||
            line.StartsWith("ERROR:", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(line, "END", StringComparison.OrdinalIgnoreCase))
        {
            _pendingReply?.TrySetResult(line);
            return;
        }

        if (line.StartsWith(">INFO:", StringComparison.OrdinalIgnoreCase))
        {
            WriteLogLine($"[MGMT <<] {line}");
            _bannerTcs?.TrySetResult(true);
            return;
        }

        if (line.StartsWith(">FATAL:", StringComparison.OrdinalIgnoreCase))
        {
            var msg = line[">FATAL:".Length..].Trim();
            CaptureErrorLine(msg);
            WriteLogLine($"[FATAL] {msg}");
            _emitEvent(new MonitorEvent { Kind = MonitorEventKind.Error, Source = "OpenVPN", Action = "Ошибка", Message = msg });
            return;
        }

        if (line.StartsWith(">PASSWORD:Need 'Auth'", StringComparison.OrdinalIgnoreCase))
        {
            WriteLogLine($"[MGMT <<] {line}");
            if (_mgmtWriter is not null && !string.IsNullOrEmpty(_pendingUsername))
            {
                if (Interlocked.CompareExchange(ref _authInFlight, 1, 0) == 0 && _cts is not null)
                {
                    var token = _cts.Token;
                    _ = Task.Run(() => SendAuthCredentialsAsync(token));
                }
            }
            else
            {
                NotifyAuthFailedOnce("Требуется логин и пароль для профиля");
            }
            return;
        }

        if (line.StartsWith(">PASSWORD:Verification Failed", StringComparison.OrdinalIgnoreCase))
        {
            WriteLogLine($"[MGMT <<] {line}");
            var detailMatch = Regex.Match(line, @"\[\s*'([^']+)'\s*\]");
            var detail = detailMatch.Success ? detailMatch.Groups[1].Value.Trim() : string.Empty;
            var msg = string.IsNullOrWhiteSpace(detail)
                ? "Неверный логин или пароль"
                : $"Неверный логин или пароль ({detail})";
            CaptureErrorLine(msg);
            NotifyAuthFailedOnce(msg);
            return;
        }

        if (line.StartsWith(">HOLD:", StringComparison.OrdinalIgnoreCase))
        {
            WriteLogLine($"[MGMT <<] {line}");
            if (_handshakeCompleted && _cts is not null)
            {
                var token = _cts.Token;
                _ = Task.Run(() => ReleaseHoldAsync(token));
            }
            return;
        }

        if (line.StartsWith(">BYTECOUNT:", StringComparison.OrdinalIgnoreCase))
        {
            var payload = line[">BYTECOUNT:".Length..];
            var parts = payload.Split(',');
            if (parts.Length >= 2 &&
                long.TryParse(parts[0], out var bytesIn) &&
                long.TryParse(parts[1], out var bytesOut))
            {
                var now = DateTime.UtcNow;
                var dt = Math.Max(0.25, (now - _prevByteSampleUtc).TotalSeconds);
                var downBps = Math.Max(0, (long)((bytesIn - _prevBytesIn) / dt));
                var upBps = Math.Max(0, (long)((bytesOut - _prevBytesOut) / dt));
                _prevBytesIn = bytesIn;
                _prevBytesOut = bytesOut;
                _prevByteSampleUtc = now;
                TrafficUpdated?.Invoke(downBps, upBps, bytesIn, bytesOut);
            }
            return;
        }

        if (line.StartsWith(">STATE:", StringComparison.OrdinalIgnoreCase))
        {
            WriteLogLine($"[MGMT <<] {line}");
            var parts = line[">STATE:".Length..].Split(',');
            if (parts.Length >= 2)
            {
                var state = parts[1];
                if (parts.Length >= 4 && !string.IsNullOrEmpty(parts[3]))
                {
                    _lastTunnelIp = parts[3];
                }
                if (parts.Length >= 5 && !string.IsNullOrEmpty(parts[4]))
                {
                    _lastRemoteIp = parts[4];
                }

                StateChanged?.Invoke(state);

                if (string.Equals(state, "CONNECTED", StringComparison.OrdinalIgnoreCase) &&
                    parts.Length >= 3 &&
                    string.Equals(parts[2], "SUCCESS", StringComparison.OrdinalIgnoreCase))
                {
                    var gw = string.IsNullOrEmpty(_lastVpnGateway) ? DeriveFallbackGateway(_lastTunnelIp) : _lastVpnGateway;
                    TunnelConnected?.Invoke(new OpenVpnConnectedArgs(
                        _lastTunnelIp,
                        _lastRemoteIp,
                        gw,
                        _pushedDnsServers.ToList()));
                }
                else if (string.Equals(state, "EXITING", StringComparison.OrdinalIgnoreCase))
                {
                    if (parts.Length >= 3 && parts[2].Contains("auth-failure", StringComparison.OrdinalIgnoreCase))
                    {
                        NotifyAuthFailedOnce("Ошибка авторизации на сервере VPN");
                    }
                }
            }
            return;
        }

        if (line.StartsWith(">LOG:", StringComparison.OrdinalIgnoreCase))
        {
            var firstComma = line.IndexOf(',');
            var secondComma = firstComma >= 0 ? line.IndexOf(',', firstComma + 1) : -1;
            var msg = secondComma >= 0 ? line[(secondComma + 1)..] : line;
            InspectOpenVpnLine(msg);
        }
    }

    private void InspectOpenVpnLine(string msg)
    {
        var normalized = Regex.Replace(msg.Trim(), @"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+", string.Empty);
        if (string.IsNullOrWhiteSpace(normalized))
        {
            return;
        }

        var now = DateTime.UtcNow;
        lock (_logLock)
        {
            if (_recentMessages.TryGetValue(normalized, out var lastUtc) && (now - lastUtc).TotalSeconds < 2.0)
            {
                return;
            }
            _recentMessages[normalized] = now;
            if (_recentMessages.Count > 256)
            {
                foreach (var stale in _recentMessages.Where(kv => (now - kv.Value).TotalSeconds > 5.0).Select(kv => kv.Key).ToList())
                {
                    _recentMessages.Remove(stale);
                }
            }
        }

        WriteLogLine(normalized);

        if (normalized.Contains("PUSH_REPLY", StringComparison.OrdinalIgnoreCase))
        {
            foreach (Match m in Regex.Matches(normalized, @"dhcp-option\s+DNS\s+(\d{1,3}(?:\.\d{1,3}){3})", RegexOptions.IgnoreCase))
            {
                var ip = m.Groups[1].Value;
                if (!_pushedDnsServers.Contains(ip))
                {
                    _pushedDnsServers.Add(ip);
                }
            }

            var gwMatch = Regex.Match(normalized, @"route-gateway\s+(\d{1,3}(?:\.\d{1,3}){3})", RegexOptions.IgnoreCase);
            if (gwMatch.Success)
            {
                _lastVpnGateway = gwMatch.Groups[1].Value;
            }
        }

        bool isError = ContainsAny(normalized,
            "ERROR", "Options error", "FATAL", "AUTH_FAILED", "TLS Error", "Cannot open");
        bool isWarningOrExit = ContainsAny(normalized,
            "WARNING", "SIGTERM", "SIGUSR1", "Exiting");
        bool isMilestone = ContainsAny(normalized,
            "OpenVPN ", "UDP link remote", "TCP connection established", "VERIFY OK",
            "Peer Connection Initiated", "PUSH_REPLY", "ovpn-dco", "Wintun",
            "TAP-Windows", "Adding WFP", "Initialization Sequence Completed");

        if (isError)
        {
            CaptureErrorLine(normalized);
        }

        if (isError || isWarningOrExit || isMilestone)
        {
            var action = normalized.Contains("AUTH_FAILED", StringComparison.OrdinalIgnoreCase)
                ? "Ошибка входа"
                : isError
                    ? "Ошибка"
                    : isWarningOrExit
                        ? "Внимание"
                        : "Событие";

            _emitEvent(new MonitorEvent
            {
                Kind = isError ? MonitorEventKind.Error : MonitorEventKind.OpenVpn,
                Source = "OpenVPN",
                Action = action,
                Message = MaskSensitiveText(normalized)
            });
        }
    }

    private static bool ContainsAny(string text, params string[] needles)
    {
        foreach (var n in needles)
        {
            if (text.Contains(n, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static string EscapeMgmt(string value)
    {
        return value.Replace("\\", "\\\\").Replace("\"", "\\\"");
    }

    private static string DeriveFallbackGateway(string tunnelIp)
    {
        var parts = tunnelIp.Split('.');
        if (parts.Length == 4)
        {
            return $"{parts[0]}.{parts[1]}.{parts[2]}.1";
        }
        return tunnelIp;
    }

    public void Dispose()
    {
        StopAsync().GetAwaiter().GetResult();
        _cmdLock.Dispose();
    }
}
