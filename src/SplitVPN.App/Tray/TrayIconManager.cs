using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;
using SplitVPN.Core.Models;

namespace SplitVPN.App.Tray;

public sealed class TrayIconManager : IDisposable
{
    private readonly NotifyIcon _notifyIcon;
    private readonly ToolStripMenuItem _toggleItem;
    private Icon? _currentIcon;
    private bool _disposed;

    public event Action? ShowRequested;
    public event Action? ToggleConnectRequested;
    public event Action? ExitRequested;

    public TrayIconManager()
    {
        var menu = new ContextMenuStrip();
        var openItem = new ToolStripMenuItem("Открыть SplitVPN");
        openItem.Click += (_, _) => ShowRequested?.Invoke();

        _toggleItem = new ToolStripMenuItem("Подключить");
        _toggleItem.Click += (_, _) => ToggleConnectRequested?.Invoke();

        var exitItem = new ToolStripMenuItem("Выход");
        exitItem.Click += (_, _) => ExitRequested?.Invoke();

        menu.Items.Add(openItem);
        menu.Items.Add(_toggleItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(exitItem);

        _notifyIcon = new NotifyIcon
        {
            Text = "SplitVPN — Отключено",
            ContextMenuStrip = menu,
            Visible = true
        };
        _notifyIcon.DoubleClick += (_, _) => ShowRequested?.Invoke();
        UpdateState(VpnConnectionState.Disconnected, "Отключено");
    }

    public void UpdateState(VpnConnectionState state, string statusText)
    {
        if (_disposed)
        {
            return;
        }

        // Neutral Black/Gray + Soft Pastel Lavender Palette
        var color = state switch
        {
            VpnConnectionState.Connected => Color.FromArgb(196, 176, 255),       // soft pastel lavender #C4B0FF
            VpnConnectionState.Connecting or VpnConnectionState.ApplyingRoutes or VpnConnectionState.Disconnecting
                => Color.FromArgb(224, 166, 75),                                 // warm amber #E0A64B
            VpnConnectionState.PausedByGame => Color.FromArgb(177, 156, 235),    // muted soft lavender #B19CEB
            VpnConnectionState.Error => Color.FromArgb(217, 75, 86),             // clean crimson #D94B56
            _ => Color.FromArgb(142, 142, 147)                                   // neutral gray #8E8E93
        };

        var oldIcon = _currentIcon;
        _currentIcon = CreateStatusIcon(color);
        _notifyIcon.Icon = _currentIcon;
        oldIcon?.Dispose();

        var shortText = $"SplitVPN — {statusText}";
        _notifyIcon.Text = shortText.Length > 63 ? shortText[..63] : shortText;

        _toggleItem.Text = state is VpnConnectionState.Connected or VpnConnectionState.Connecting or VpnConnectionState.ApplyingRoutes
            ? "Отключить"
            : "Подключить";
    }

    private static Icon CreateStatusIcon(Color fill)
    {
        using var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);

            using var outer = new SolidBrush(Color.FromArgb(14, 14, 16)); // pure neutral black #0E0E10
            g.FillEllipse(outer, 2, 2, 28, 28);

            using var ring = new Pen(fill, 4f);
            g.DrawEllipse(ring, 5, 5, 22, 22);

            using var core = new SolidBrush(fill);
            g.FillEllipse(core, 11, 11, 10, 10);
        }

        IntPtr hIcon = bmp.GetHicon();
        try
        {
            return (Icon)Icon.FromHandle(hIcon).Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;
        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        _currentIcon?.Dispose();
    }
}
