using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using SplitVPN.App.Themes;
using SplitVPN.App.Tray;
using SplitVPN.App.ViewModels;
using SplitVPN.App.Views;
using SplitVPN.Core.Models;
using SplitVPN.Core.Networking;
using SplitVPN.Core.Services;

namespace SplitVPN.App;

public partial class MainWindow : Window
{
    private readonly SplitVpnController _controller;
    private readonly MainViewModel _vm;
    private readonly TrayIconManager _tray;
    private bool _allowExit;
    private bool _isUiReady;
    private bool _isCredentialsDialogOpen;

    public MainWindow(SplitVpnController controller)
    {
        InitializeComponent();
        _controller = controller;
        _vm = new MainViewModel(controller);
        DataContext = _vm;
        _isUiReady = true;
        ApplyActiveTab();

        SourceInitialized += (_, _) => ThemeManager.ApplyWindowTitleBarTheme(this, ThemeManager.CurrentTheme);
        UpdateThemeIcon();

        _tray = new TrayIconManager();
        _tray.ShowRequested += () => Dispatcher.BeginInvoke(RestoreFromTray);
        _tray.ToggleConnectRequested += () => Dispatcher.BeginInvoke(async () => await ToggleConnectAsync());
        _tray.ExitRequested += () => Dispatcher.BeginInvoke(ExitApplication);

        _controller.SnapshotChanged += snap => Dispatcher.BeginInvoke(() => _tray.UpdateState(snap.State, snap.StatusText));
        _controller.AuthPromptNeeded += msg => Dispatcher.BeginInvoke(() => PromptAndConnect(msg));
    }

    public void TriggerAutoConnect()
    {
        Dispatcher.BeginInvoke(async () =>
        {
            if (_vm.SelectedProfile is null) return;
            var saved = _controller.GetSavedCredentials(_vm.SelectedProfile.Id);
            if (_vm.SelectedProfile.RequiresAuth && saved is null) return;
            await _controller.ConnectAsync(_vm.SelectedProfile, saved);
        });
    }

    private void UpdateThemeIcon()
    {
        if (ThemeIconPath is not null && System.Windows.Application.Current?.TryFindResource(_vm.ThemeIconKey) is Geometry geo)
        {
            ThemeIconPath.Data = geo;
        }
    }

    private void ToggleTheme_Click(object sender, RoutedEventArgs e)
    {
        _vm.ToggleTheme();
        UpdateThemeIcon();
    }

    private void ThemeRadio_Click(object sender, RoutedEventArgs e) => UpdateThemeIcon();

    private void RestoreFromTray()
    {
        if (!IsVisible)
        {
            Show();
        }
        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }
        Activate();
    }

    private async void ExitApplication()
    {
        _allowExit = true;
        await _controller.DisconnectAsync();
        _tray.Dispose();
        System.Windows.Application.Current.Shutdown();
    }

    private void Window_Closing(object sender, CancelEventArgs e)
    {
        _vm.SaveSettings();
        if (!_allowExit && _vm.MinimizeToTrayOnClose)
        {
            e.Cancel = true;
            Hide();
        }
        else
        {
            _tray.Dispose();
        }
    }

    // Layout-independent physical hotkeys (work in RU & EN)
    private async void Window_PreviewKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            _vm.CancelAllDeleteConfirmations();
            if (TunnelingSitesView.Visibility == Visibility.Visible || TunnelingAppsView.Visibility == Visibility.Visible)
            {
                ShowTunnelingHub();
                e.Handled = true;
            }
            return;
        }

        if ((Keyboard.Modifiers & ModifierKeys.Control) != ModifierKeys.Control)
        {
            return;
        }

        switch (e.Key)
        {
            case Key.O:
                ImportOvpn_Click(sender, e);
                e.Handled = true;
                break;
            case Key.T:
                ToggleTheme_Click(sender, e);
                e.Handled = true;
                break;
            case Key.K:
                await ToggleConnectAsync();
                e.Handled = true;
                break;
            case Key.D1:
                NavConnect.IsChecked = true;
                e.Handled = true;
                break;
            case Key.D2:
                NavTunneling.IsChecked = true;
                e.Handled = true;
                break;
            case Key.D3:
                NavMonitor.IsChecked = true;
                e.Handled = true;
                break;
            case Key.D4:
                NavSettings.IsChecked = true;
                e.Handled = true;
                break;
        }
    }

    private void Nav_Checked(object sender, RoutedEventArgs e)
    {
        if (!_isUiReady) return;
        ApplyActiveTab();
    }

    private void ApplyActiveTab()
    {
        if (ViewConnect is null || ViewTunneling is null || ViewMonitor is null || ViewSettings is null ||
            NavConnect is null || NavTunneling is null || NavMonitor is null || NavSettings is null)
        {
            return;
        }

        ViewConnect.Visibility = NavConnect.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ViewTunneling.Visibility = NavTunneling.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ViewMonitor.Visibility = NavMonitor.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        ViewSettings.Visibility = NavSettings.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;

        if (NavTunneling.IsChecked == true)
        {
            ShowTunnelingHub();
        }
    }

    private void ShowTunnelingHub()
    {
        TunnelingHub.Visibility = Visibility.Visible;
        TunnelingSitesView.Visibility = Visibility.Collapsed;
        TunnelingAppsView.Visibility = Visibility.Collapsed;
    }

    private void OpenSitesSubView_Click(object sender, MouseButtonEventArgs e)
    {
        TunnelingHub.Visibility = Visibility.Collapsed;
        TunnelingSitesView.Visibility = Visibility.Visible;
        TunnelingAppsView.Visibility = Visibility.Collapsed;
    }

    private void OpenAppsSubView_Click(object sender, MouseButtonEventArgs e)
    {
        TunnelingHub.Visibility = Visibility.Collapsed;
        TunnelingSitesView.Visibility = Visibility.Collapsed;
        TunnelingAppsView.Visibility = Visibility.Visible;
    }

    private void BackToTunnelingHub_Click(object sender, RoutedEventArgs e) => ShowTunnelingHub();

    private void Window_DragOver(object sender, System.Windows.DragEventArgs e)
    {
        if (e.Data.GetDataPresent(System.Windows.DataFormats.FileDrop))
        {
            var files = (string[])e.Data.GetData(System.Windows.DataFormats.FileDrop);
            e.Effects = files.Any(f => f.EndsWith(".ovpn", StringComparison.OrdinalIgnoreCase))
                ? System.Windows.DragDropEffects.Copy
                : System.Windows.DragDropEffects.None;
        }
        else
        {
            e.Effects = System.Windows.DragDropEffects.None;
        }
        e.Handled = true;
    }

    private void Window_Drop(object sender, System.Windows.DragEventArgs e)
    {
        if (!e.Data.GetDataPresent(System.Windows.DataFormats.FileDrop)) return;

        var files = (string[])e.Data.GetData(System.Windows.DataFormats.FileDrop);
        foreach (var f in files.Where(x => x.EndsWith(".ovpn", StringComparison.OrdinalIgnoreCase)))
        {
            _vm.ImportProfile(f);
        }
    }

    private void ImportOvpn_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Выберите файл .ovpn",
            Filter = "OpenVPN Profiles (*.ovpn)|*.ovpn|All files (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) == true)
        {
            _vm.ImportProfile(dlg.FileName);
        }
    }

    private void DiscoverProfiles_Click(object sender, RoutedEventArgs e)
    {
        var found = NetworkAdapterDetector.DiscoverOpenVpnGuiProfiles();
        if (found.Count == 0)
        {
            _vm.ShowToast("Профили OpenVPN GUI не найдены");
            return;
        }

        int added = 0;
        foreach (var f in found)
        {
            if (_vm.ImportProfile(f)) added++;
        }
        _vm.ShowToast(added > 0 ? $"Добавлено: {added}" : $"Найдено профилей: {found.Count}");
    }

    private void ProfileCard_Click(object sender, MouseButtonEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is ProfileItemViewModel item)
        {
            _vm.SelectedProfile = item.Profile;
        }
    }

    private void ProfileStartDelete_Click(object sender, RoutedEventArgs e)
    {
        e.Handled = true;
        if ((sender as FrameworkElement)?.DataContext is ProfileItemViewModel item)
        {
            _vm.CancelAllDeleteConfirmations();
            item.IsConfirmingDelete = true;
        }
    }

    private void ProfileConfirmDelete_Click(object sender, RoutedEventArgs e)
    {
        e.Handled = true;
        if ((sender as FrameworkElement)?.DataContext is ProfileItemViewModel item)
        {
            _vm.DeleteProfileConfirmed(item);
        }
    }

    private void ProfileCancelDelete_Click(object sender, RoutedEventArgs e)
    {
        e.Handled = true;
        if ((sender as FrameworkElement)?.DataContext is ProfileItemViewModel item)
        {
            item.IsConfirmingDelete = false;
        }
    }

    private async void ToggleConnect_Click(object sender, RoutedEventArgs e) => await ToggleConnectAsync();

    private async Task ToggleConnectAsync()
    {
        if (_controller.Snapshot.State is VpnConnectionState.Connected or VpnConnectionState.Connecting or VpnConnectionState.ApplyingRoutes)
        {
            await _controller.DisconnectAsync();
            return;
        }

        if (_vm.SelectedProfile is null)
        {
            _vm.ShowToast("Сначала добавьте конфиг (+)");
            return;
        }

        var saved = _controller.GetSavedCredentials(_vm.SelectedProfile.Id);
        if (_vm.SelectedProfile.RequiresAuth && saved is null)
        {
            PromptAndConnect(null);
            return;
        }

        await _controller.ConnectAsync(_vm.SelectedProfile, saved);
    }

    private async void PromptAndConnect(string? message)
    {
        if (_vm.SelectedProfile is null || _isCredentialsDialogOpen) return;

        _isCredentialsDialogOpen = true;
        try
        {
            RestoreFromTray();

            var saved = _controller.GetSavedCredentials(_vm.SelectedProfile.Id);
            var dlg = new CredentialsWindow(_vm.SelectedProfile.Name, message, saved?.Username);
            if (IsLoaded && IsVisible)
            {
                dlg.Owner = this;
                dlg.WindowStartupLocation = WindowStartupLocation.CenterOwner;
            }
            else
            {
                dlg.WindowStartupLocation = WindowStartupLocation.CenterScreen;
                dlg.ShowInTaskbar = true;
            }

            if (dlg.ShowDialog() == true)
            {
                _controller.SaveCredentials(_vm.SelectedProfile.Id, dlg.Username, dlg.Password, dlg.Remember);
                _vm.RefreshCredentialsState();
                await _controller.ConnectAsync(_vm.SelectedProfile, new Core.Storage.StoredCredentials(dlg.Username, dlg.Password));
            }
        }
        finally
        {
            _isCredentialsDialogOpen = false;
        }
    }

    private async void CheckExternalIps_Click(object sender, RoutedEventArgs e)
    {
        _vm.IpCheckResultText = "Проверяем…";
        var res = await _controller.CheckExternalIpsAsync();
        _vm.IpCheckResultText = $"РФ: {res.RussianPathResult}\nVPN: {res.ForeignPathResult}";
    }

    private async void RefreshDatabases_Click(object sender, RoutedEventArgs e)
    {
        var progress = new Progress<string>(msg => _vm.DatabaseStatusText = msg);
        await _controller.RefreshDatabasesAsync(progress);
        _vm.UpdateDatabaseStatusLabel();
        _vm.ShowToast("Базы обновлены");
    }

    private async void ApplyRules_Click(object sender, RoutedEventArgs e)
    {
        await _controller.ApplyLiveRulesAsync();
        _vm.ClearPendingRuleChanges();
        _vm.ShowToast("Правила применены");
    }

    private void DomainTest_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter) TestDomain_Click(sender, e);
    }

    private async void TestDomain_Click(object sender, RoutedEventArgs e)
    {
        var verdict = await _controller.TestDomainAsync(_vm.DomainTestInput);
        var ipPart = string.IsNullOrEmpty(verdict.ResolvedIp) ? "" : $" [{verdict.ResolvedIp}]";
        _vm.DomainTestResult = $"{verdict.Input}{ipPart} → {verdict.Verdict}\n{verdict.Reason}";
        _vm.DomainTestBrush = verdict.GoesViaVpn
            ? (System.Windows.Media.Brush)System.Windows.Application.Current.FindResource("ArtTime")
            : (System.Windows.Media.Brush)System.Windows.Application.Current.FindResource("ArtSuccess");
    }

    private void AddDomain_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter) _vm.AddDomainRule();
    }

    private void AddDomain_Click(object sender, RoutedEventArgs e) => _vm.AddDomainRule();

    private void ImportSitesMerge_Click(object sender, RoutedEventArgs e)
    {
        var defaultDir = Path.Combine(AppContext.BaseDirectory, "lists");
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Импорт списка сайтов",
            Filter = "Списки (*.txt;*.list;*.csv)|*.txt;*.list;*.csv|Все файлы (*.*)|*.*",
            InitialDirectory = Directory.Exists(defaultDir) ? defaultDir : AppContext.BaseDirectory
        };
        if (dlg.ShowDialog(this) == true)
        {
            _vm.ImportSitesFromFile(dlg.FileName, replaceExisting: false);
        }
    }

    private void ExportSites_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Экспорт списка сайтов",
            Filter = "Текстовый файл (*.txt)|*.txt",
            FileName = "splitvpn-sites.txt"
        };
        if (dlg.ShowDialog(this) == true)
        {
            _vm.ExportSitesToFile(dlg.FileName);
        }
    }

    private void StartClearSites_Click(object sender, RoutedEventArgs e)
    {
        if (_vm.DomainRules.Count == 0 && _vm.CidrRules.Count == 0) return;
        ClearSitesBtn.Visibility = Visibility.Collapsed;
        ConfirmClearSitesBtn.Visibility = Visibility.Visible;
        CancelClearSitesBtn.Visibility = Visibility.Visible;
    }

    private void ConfirmClearSites_Click(object sender, RoutedEventArgs e)
    {
        _vm.ClearAllSites();
        ResetClearSitesButtons();
    }

    private void CancelClearSites_Click(object sender, RoutedEventArgs e) => ResetClearSitesButtons();

    private void ResetClearSitesButtons()
    {
        ClearSitesBtn.Visibility = Visibility.Visible;
        ConfirmClearSitesBtn.Visibility = Visibility.Collapsed;
        CancelClearSitesBtn.Visibility = Visibility.Collapsed;
    }

    private void SiteRule_Changed(object sender, RoutedEventArgs e) => _vm.NotifyRuleItemChanged(isAppRule: false);

    private void DeleteDomain_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is DomainRule rule)
        {
            _vm.RemoveDomainRule(rule);
        }
    }

    private void AddCidr_Click(object sender, RoutedEventArgs e) => _vm.AddCidrRule();

    private void DeleteCidr_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is CidrRule rule)
        {
            _vm.RemoveCidrRule(rule);
        }
    }

    private void AddExe_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Выберите .exe",
            Filter = "Программы (*.exe)|*.exe"
        };
        if (dlg.ShowDialog(this) == true && _vm.AddAppRule(dlg.FileName))
        {
            _vm.ShowToast($"Добавлено: {Path.GetFileName(dlg.FileName)}");
        }
    }

    private void PickProcess_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new ProcessPickerWindow();
        if (IsLoaded && IsVisible)
        {
            dlg.Owner = this;
        }
        else
        {
            dlg.WindowStartupLocation = WindowStartupLocation.CenterScreen;
            dlg.ShowInTaskbar = true;
        }

        if (dlg.ShowDialog() == true && dlg.SelectedProcess is not null)
        {
            if (_vm.AddAppRule(dlg.SelectedProcess.ExePath, dlg.SelectedProcess.ExeName))
            {
                _vm.ShowToast($"Добавлено: {dlg.SelectedProcess.ExeName}");
            }
        }
    }

    private void ScanGamesFolder_Click(object sender, RoutedEventArgs e)
    {
        using var dlg = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = "Выберите папку с играми"
        };
        if (dlg.ShowDialog() != System.Windows.Forms.DialogResult.OK || string.IsNullOrWhiteSpace(dlg.SelectedPath))
        {
            return;
        }

        int added = 0;
        foreach (var file in Directory.EnumerateFiles(dlg.SelectedPath, "*.exe", SearchOption.AllDirectories))
        {
            var name = Path.GetFileName(file).ToLowerInvariant();
            if (name.Contains("unins") || name.Contains("redist") || name.Contains("setup") || name.Contains("crash"))
            {
                continue;
            }
            if (_vm.AddAppRule(file)) added++;
            if (added >= 40) break;
        }
        _vm.ShowToast($"Добавлено игр: {added}");
    }

    private void AppRule_Changed(object sender, RoutedEventArgs e)
    {
        if (!_isUiReady) return;
        _vm.NotifyRuleItemChanged(isAppRule: true);
    }

    private void AppRuleMode_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (!_isUiReady || e.RemovedItems.Count == 0 || e.AddedItems.Count == 0) return;
        _vm.NotifyRuleItemChanged(isAppRule: true);
    }

    private void DeleteApp_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is AppRule rule)
        {
            _vm.RemoveAppRule(rule);
        }
    }

    private void CopyLogs_Click(object sender, RoutedEventArgs e)
    {
        var text = _vm.ExportEventsText();
        if (!string.IsNullOrEmpty(text))
        {
            System.Windows.Clipboard.SetText(text);
            _vm.ShowToast("Логи скопированы");
        }
    }

    private void ClearLogs_Click(object sender, RoutedEventArgs e) => _vm.ClearEvents();

    private void BrowseOpenVpn_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Укажите путь к openvpn.exe",
            Filter = "openvpn.exe|openvpn.exe|Executable (*.exe)|*.exe"
        };
        if (dlg.ShowDialog(this) == true)
        {
            _vm.OpenVpnPath = dlg.FileName;
            _vm.ShowToast("Путь обновлён");
        }
    }

    private void ResetCredentials_Click(object sender, RoutedEventArgs e) => _vm.ResetSelectedProfileCredentials();

    private void CleanupRoutes_Click(object sender, RoutedEventArgs e)
    {
        var removed = _controller.CleanupStaleRoutes();
        _vm.ShowToast($"Удалено маршрутов: {removed}");
    }
}
