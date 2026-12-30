using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Input;
using SplitVPN.App.Themes;

namespace SplitVPN.App.Views;

public sealed record RunningProcessItem(int Pid, string ExeName, string WindowTitle, string ExePath);

public partial class ProcessPickerWindow : Window
{
    private List<RunningProcessItem> _allProcesses = new();
    public RunningProcessItem? SelectedProcess { get; private set; }

    public ProcessPickerWindow()
    {
        InitializeComponent();
        SourceInitialized += (_, _) => ThemeManager.ApplyWindowTitleBarTheme(this, ThemeManager.CurrentTheme);
        PreviewKeyDown += (_, e) => { if (e.Key == Key.Escape) DialogResult = false; };
        LoadProcesses();
    }

    private void LoadProcesses()
    {
        var list = new List<RunningProcessItem>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                string path = string.Empty;
                try { path = p.MainModule?.FileName ?? string.Empty; } catch { }
                var exe = !string.IsNullOrEmpty(path) ? Path.GetFileName(path) : $"{p.ProcessName}.exe";
                list.Add(new RunningProcessItem(p.Id, exe, p.MainWindowTitle ?? string.Empty, path));
            }
            catch { }
            finally
            {
                p.Dispose();
            }
        }

        _allProcesses = list
            .OrderByDescending(x => !string.IsNullOrEmpty(x.WindowTitle))
            .ThenBy(x => x.ExeName)
            .ToList();

        ApplyFilter();
    }

    private void ApplyFilter()
    {
        var filter = FilterBox.Text.Trim();
        ProcessGrid.ItemsSource = string.IsNullOrEmpty(filter)
            ? _allProcesses
            : _allProcesses.Where(p =>
                p.ExeName.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                p.WindowTitle.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                p.ExePath.Contains(filter, StringComparison.OrdinalIgnoreCase)).ToList();
    }

    private void FilterBox_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e) => ApplyFilter();
    private void Refresh_Click(object sender, RoutedEventArgs e) => LoadProcesses();
    private void ProcessGrid_DoubleClick(object sender, MouseButtonEventArgs e) => Select_Click(sender, e);

    private void Select_Click(object sender, RoutedEventArgs e)
    {
        if (ProcessGrid.SelectedItem is RunningProcessItem item)
        {
            SelectedProcess = item;
            DialogResult = true;
        }
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => DialogResult = false;
}
