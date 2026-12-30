namespace SplitVPN.Core.Models;

public enum VpnConnectionState
{
    Disconnected,
    Connecting,
    ApplyingRoutes,
    Connected,
    Disconnecting,
    PausedByGame,
    Error
}

public sealed class ConnectionSnapshot
{
    public VpnConnectionState State { get; set; } = VpnConnectionState.Disconnected;
    public string StatusText { get; set; } = "Отключено";
    public string? ActiveProfileName { get; set; }
    public string? TunnelIp { get; set; }
    public string? VpnGateway { get; set; }
    public string? RemoteServerIp { get; set; }
    public string? PhysicalAdapterName { get; set; }
    public string? PhysicalGateway { get; set; }
    public string? VpnAdapterName { get; set; }
    public List<string> PushedDnsServers { get; set; } = new();

    public int BypassRouteCount { get; set; }
    public int ForceVpnRouteCount { get; set; }
    public int DynamicDnsRouteCount { get; set; }
    public int TrackedAppRouteCount { get; set; }

    public long DownloadBps { get; set; }
    public long UploadBps { get; set; }
    public long TotalBytesIn { get; set; }
    public long TotalBytesOut { get; set; }

    public long ConnectDurationMs { get; set; }
    public bool DnsProxyActive { get; set; }
    public string DnsProxyStatusMessage { get; set; } = "Ожидание подключения";
    public string? LastError { get; set; }
    public string? ActiveGameOverride { get; set; }
}
