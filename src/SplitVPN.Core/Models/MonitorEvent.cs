namespace SplitVPN.Core.Models;

public enum MonitorEventKind
{
    Info,
    OpenVpn,
    Route,
    Dns,
    App,
    Error
}

public sealed class MonitorEvent
{
    public DateTime Timestamp { get; init; } = DateTime.Now;
    public MonitorEventKind Kind { get; init; }
    public string Source { get; init; } = string.Empty;
    public string Destination { get; init; } = string.Empty;
    public string Action { get; init; } = string.Empty;
    public string Message { get; init; } = string.Empty;

    public string TimeText => Timestamp.ToString("HH:mm:ss");
}
