using System.Windows;
using System.Windows.Input;
using SplitVPN.App.Themes;

namespace SplitVPN.App.Views;

public partial class CredentialsWindow : Window
{
    public string Username => UsernameBox.Text.Trim();
    public string Password => PasswordBox.Password;
    public bool Remember => RememberCheck.IsChecked == true;

    public CredentialsWindow(string profileName, string? message = null, string? initialUsername = null)
    {
        InitializeComponent();
        SourceInitialized += (_, _) => ThemeManager.ApplyWindowTitleBarTheme(this, ThemeManager.CurrentTheme);

        if (!string.IsNullOrWhiteSpace(message))
        {
            SubtitleText.Text = $"{profileName} — {message}";
            SubtitleText.Foreground = TryFindResource("ArtDanger") as System.Windows.Media.Brush ?? System.Windows.Media.Brushes.IndianRed;
        }
        else
        {
            SubtitleText.Text = $"Профиль: {profileName}";
        }

        if (!string.IsNullOrEmpty(initialUsername))
        {
            UsernameBox.Text = initialUsername;
            if (!string.IsNullOrWhiteSpace(message))
            {
                UsernameBox.Focus();
                UsernameBox.SelectAll();
            }
            else
            {
                PasswordBox.Focus();
            }
        }
        else
        {
            UsernameBox.Focus();
        }
    }

    private void PasswordBox_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            Ok_Click(sender, e);
        }
        else if (e.Key == Key.Escape)
        {
            DialogResult = false;
        }
    }

    private void Ok_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(Username))
        {
            System.Windows.MessageBox.Show("Введите логин.", "SplitVPN", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        DialogResult = true;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => DialogResult = false;
}
