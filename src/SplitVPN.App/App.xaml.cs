using System.IO;
using System.Threading;
using System.Windows;
using System.Windows.Threading;
using SplitVPN.App.Themes;
using SplitVPN.Core.Services;

namespace SplitVPN.App;

public partial class App : System.Windows.Application
{
    private Mutex? _singleInstanceMutex;
    private SplitVpnController? _controller;
    private MainWindow? _mainWindow;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        DispatcherUnhandledException += OnDispatcherUnhandledException;

        _singleInstanceMutex = new Mutex(true, @"Global\SplitVPN.Desktop.SingleInstance", out bool isNew);
        if (!isNew)
        {
            System.Windows.MessageBox.Show(
                "SplitVPN уже запущен. Проверьте иконку в системном трее.",
                "SplitVPN",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            Shutdown();
            return;
        }

        _controller = new SplitVpnController();
        ThemeManager.ApplyTheme(_controller.Settings.Theme);

        _mainWindow = new MainWindow(_controller);
        MainWindow = _mainWindow;

        bool launchedMinimized = e.Args.Any(a => string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase))
                                 || _controller.Settings.StartMinimized;
        if (!launchedMinimized)
        {
            _mainWindow.Show();
        }

        if (_controller.Settings.AutoConnectOnStartup)
        {
            _mainWindow.TriggerAutoConnect();
        }
    }

    private static void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        try
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "SplitVPN");
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, "crash.log"), $"{DateTime.Now:yyyy-MM-dd HH:mm:ss}\r\n{e.Exception}\r\n");
        }
        catch { }

        System.Windows.MessageBox.Show(
            $"Непредвиденная ошибка:\n{e.Exception.Message}\n\nПодробности записаны в %APPDATA%\\SplitVPN\\crash.log",
            "SplitVPN",
            MessageBoxButton.OK,
            MessageBoxImage.Error);
        e.Handled = true;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _controller?.Dispose();
        _singleInstanceMutex?.Dispose();
        base.OnExit(e);
    }
}
