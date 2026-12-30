using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using SplitVPN.Core.Models;
using SplitVPN.Core.Networking;
using Xunit;

namespace SplitVPN.Tests;

public sealed class OpenVpnManagementProtocolTests
{
    [Fact]
    public async Task ManagementHandshake_StrictlySequential_NoPipelining_AndCompletesConnected()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "SplitVPN_MgmtTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        var logPath = Path.Combine(tempDir, "openvpn.log");

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var receivedCommands = new List<string>();
        var pipeliningDetected = new List<string>();
        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            using var stream = client.GetStream();
            using var reader = new StreamReader(stream, Encoding.UTF8);
            using var writer = new StreamWriter(stream, new UTF8Encoding(false)) { AutoFlush = true, NewLine = "\r\n" };

            await writer.WriteLineAsync(">INFO:OpenVPN Management Interface Version 7 -- type 'help' for more info");
            await writer.WriteLineAsync(">HOLD:Waiting for hold release:0");

            string[] startupExpect = ["version 6", "state on", "log on", "bytecount 1", "hold off", "hold release"];
            foreach (var expected in startupExpect)
            {
                var cmd = await reader.ReadLineAsync();
                Assert.Equal(expected, cmd);
                receivedCommands.Add(cmd!);

                await Task.Delay(40);
                if (stream.DataAvailable)
                {
                    pipeliningDetected.Add($"After '{expected}'");
                }

                await writer.WriteLineAsync($"SUCCESS: {expected} ok");
            }

            await writer.WriteLineAsync(">PASSWORD:Need 'Auth' username/password");

            var userCmd = await reader.ReadLineAsync();
            Assert.Equal("username \"Auth\" \"corp\\\\user\"", userCmd);
            receivedCommands.Add(userCmd!);

            await Task.Delay(40);
            if (stream.DataAvailable)
            {
                pipeliningDetected.Add("After 'username'");
            }
            await writer.WriteLineAsync("SUCCESS: 'Auth' username entered, but not yet verified");

            var passCmd = await reader.ReadLineAsync();
            Assert.Equal("password \"Auth\" \"sec\\\"ret\"", passCmd);
            receivedCommands.Add(passCmd!);
            await writer.WriteLineAsync("SUCCESS: 'Auth' password entered, but not yet verified");

            await writer.WriteLineAsync(">LOG:1700000000,I,PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.8.0.1,dhcp-option DNS 1.1.1.1,route-gateway 10.8.0.1,ifconfig 10.8.0.42 255.255.255.0'");
            await writer.WriteLineAsync(">STATE:1700000001,CONNECTED,SUCCESS,10.8.0.42,203.0.113.10,1194,,");

            // Keep socket open until client sends SIGTERM or disconnects
            try
            {
                while (await reader.ReadLineAsync() is { } tail)
                {
                    if (tail == "signal SIGTERM")
                    {
                        await writer.WriteLineAsync("SUCCESS: signal SIGTERM thrown");
                        break;
                    }
                }
            }
            catch { }
        });

        try
        {
            var events = new List<MonitorEvent>();
            using var mgr = new OpenVpnProcessManager(e => { lock (events) events.Add(e); }, logPath);

            var connectedTcs = new TaskCompletionSource<OpenVpnConnectedArgs>(TaskCreationOptions.RunContinuationsAsynchronously);
            mgr.TunnelConnected += args => connectedTcs.TrySetResult(args);

            await mgr.ConnectManagementSessionAsync(port, @"corp\user", "sec\"ret", process: null);

            var connected = await connectedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await mgr.StopAsync();
            await serverTask.WaitAsync(TimeSpan.FromSeconds(5));

            Assert.Empty(pipeliningDetected);
            Assert.Equal("10.8.0.42", connected.TunnelIp);
            Assert.Equal("203.0.113.10", connected.RemoteServerIp);
            Assert.Equal("10.8.0.1", connected.VpnGateway);
            Assert.Equal(["10.8.0.1", "1.1.1.1"], connected.PushedDnsServers);

            Assert.True(File.Exists(logPath));
            var logText = await File.ReadAllTextAsync(logPath);
            Assert.DoesNotContain("sec\\\"ret", logText);
            Assert.DoesNotContain("secret", logText);
            Assert.Contains("[***]", logText);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task ManagementHandshake_VerificationFailed_RaisesAuthFailed()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            using var stream = client.GetStream();
            using var reader = new StreamReader(stream, Encoding.UTF8);
            using var writer = new StreamWriter(stream, new UTF8Encoding(false)) { AutoFlush = true, NewLine = "\r\n" };

            await writer.WriteLineAsync(">INFO:OpenVPN Management Interface Version 7");
            await writer.WriteLineAsync(">HOLD:Waiting for hold release:0");

            for (int i = 0; i < 6; i++)
            {
                _ = await reader.ReadLineAsync();
                await writer.WriteLineAsync("SUCCESS: ok");
            }

            await writer.WriteLineAsync(">PASSWORD:Verification Failed: 'Auth'");

            try
            {
                while (await reader.ReadLineAsync() is { } tail)
                {
                    if (tail == "signal SIGTERM")
                    {
                        await writer.WriteLineAsync("SUCCESS: signal SIGTERM thrown");
                        break;
                    }
                }
            }
            catch { }
        });

        using var mgr = new OpenVpnProcessManager(_ => { });
        var authFailedTcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        mgr.AuthFailed += msg => authFailedTcs.TrySetResult(msg);

        await mgr.ConnectManagementSessionAsync(port, "user", "wrong", process: null);
        var msg = await authFailedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await mgr.StopAsync();
        await serverTask.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Contains("Неверный логин или пароль", msg);
    }

    [Fact]
    public async Task ManagementHandshake_VerificationFailedAndExitingAuthFailure_RaisesAuthFailedOnce()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            using var stream = client.GetStream();
            using var reader = new StreamReader(stream, Encoding.UTF8);
            using var writer = new StreamWriter(stream, new UTF8Encoding(false)) { AutoFlush = true, NewLine = "\r\n" };

            await writer.WriteLineAsync(">INFO:OpenVPN Management Interface Version 7");
            await writer.WriteLineAsync(">HOLD:Waiting for hold release:0");

            for (int i = 0; i < 6; i++)
            {
                _ = await reader.ReadLineAsync();
                await writer.WriteLineAsync("SUCCESS: ok");
            }

            await writer.WriteLineAsync(">PASSWORD:Verification Failed: 'Auth' [' user test.user authentication failed']");
            await writer.WriteLineAsync(">STATE:1700000001,EXITING,auth-failure,,,,,");

            try
            {
                while (await reader.ReadLineAsync() is { } tail)
                {
                    if (tail == "signal SIGTERM")
                    {
                        await writer.WriteLineAsync("SUCCESS: signal SIGTERM thrown");
                        break;
                    }
                }
            }
            catch { }
        });

        using var mgr = new OpenVpnProcessManager(_ => { });
        var messages = new List<string>();
        var firstEventTcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        mgr.AuthFailed += msg =>
        {
            lock (messages) messages.Add(msg);
            firstEventTcs.TrySetResult(msg);
        };

        await mgr.ConnectManagementSessionAsync(port, "test.user", "wrong", process: null);
        var msg = await firstEventTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await Task.Delay(150);
        await mgr.StopAsync();
        await serverTask.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Single(messages);
        Assert.Contains("Неверный логин или пароль", msg);
        Assert.Contains("test.user", msg);
    }

    [Fact]
    public async Task RealOpenVpnExe_PassesHoldAndAuthPrompt_ReachesWaitState()
    {
        const string ovpnExe = @"C:\Program Files\OpenVPN\bin\openvpn.exe";
        var sourceOvpn = Environment.GetEnvironmentVariable("SPLITVPN_TEST_OVPN_PATH");
        if (!File.Exists(ovpnExe) || string.IsNullOrWhiteSpace(sourceOvpn) || !File.Exists(sourceOvpn))
        {
            return;
        }

        var rawOvpn = await File.ReadAllTextAsync(sourceOvpn);
        var caMatch = Regex.Match(rawOvpn, @"<ca>.*?</ca>", RegexOptions.Singleline | RegexOptions.IgnoreCase);
        if (!caMatch.Success)
        {
            return;
        }

        var tempDir = Path.Combine(Path.GetTempPath(), "SplitVPN_RealOvpnTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        var cfgPath = Path.Combine(tempDir, "local-test.ovpn");
        var logPath = Path.Combine(tempDir, "openvpn.log");
        int mgmtPort = OpenVpnProcessManager.FindFreeTcpPort();

        var cfg = string.Join("\r\n",
        [
            "client",
            "dev tun",
            "nobind",
            "remote 127.0.0.1 19999 udp",
            "auth-user-pass",
            "auth-nocache",
            "verb 3",
            $"management 127.0.0.1 {mgmtPort}",
            "management-hold",
            "management-signal",
            "management-query-passwords",
            caMatch.Value
        ]) + "\r\n";
        await File.WriteAllTextAsync(cfgPath, cfg, new UTF8Encoding(false));

        try
        {
            var states = new List<string>();
            var waitTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var mgr = new OpenVpnProcessManager(_ => { }, logPath);
            mgr.StateChanged += s =>
            {
                lock (states) states.Add(s);
                if (string.Equals(s, "WAIT", StringComparison.OrdinalIgnoreCase))
                {
                    waitTcs.TrySetResult(true);
                }
            };

            await mgr.StartAsync(ovpnExe, cfgPath, mgmtPort, "testuser", "testpass");
            bool reachedWait = await waitTcs.Task.WaitAsync(TimeSpan.FromSeconds(8));
            await mgr.StopAsync();

            Assert.True(reachedWait);
            Assert.False(mgr.IsRunning);
            Assert.Contains(states, s => string.Equals(s, "WAIT", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }
}
