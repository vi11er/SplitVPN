using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using SplitVPN.Core.Models;

namespace SplitVPN.App.Themes;

public static class ThemeManager
{
    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaBorderColor = 34;
    private const int DwmwaCaptionColor = 35;
    private static readonly Uri DarkUri = new("Themes/ArtCutDark.xaml", UriKind.Relative);
    private static readonly Uri LightUri = new("Themes/ArtCutLight.xaml", UriKind.Relative);

    public static AppTheme CurrentTheme { get; private set; } = AppTheme.Dark;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    public static void ApplyTheme(AppTheme theme)
    {
        CurrentTheme = theme;
        var app = System.Windows.Application.Current;
        if (app is null)
        {
            return;
        }

        var dicts = app.Resources.MergedDictionaries;
        var existingPalette = dicts.FirstOrDefault(d =>
            d.Source is not null &&
            (d.Source.OriginalString.Contains("ArtCutDark.xaml", StringComparison.OrdinalIgnoreCase) ||
             d.Source.OriginalString.Contains("ArtCutLight.xaml", StringComparison.OrdinalIgnoreCase)));

        var target = new ResourceDictionary { Source = theme == AppTheme.Light ? LightUri : DarkUri };

        if (existingPalette is not null)
        {
            int idx = dicts.IndexOf(existingPalette);
            dicts[idx] = target;
        }
        else
        {
            dicts.Insert(0, target);
        }

        foreach (Window win in app.Windows)
        {
            ApplyWindowTitleBarTheme(win, theme);
        }
    }

    public static void ApplyWindowTitleBarTheme(Window window, AppTheme theme)
    {
        try
        {
            var hwnd = new WindowInteropHelper(window).Handle;
            if (hwnd == IntPtr.Zero)
            {
                return;
            }
            int isDark = theme == AppTheme.Dark ? 1 : 0;
            DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref isDark, sizeof(int));

            // Seamless Windows 11 native title bar matching our neutral charcoal/milky header (COLORREF = 0x00BBGGRR)
            int captionColor = theme == AppTheme.Dark ? 0x00161414 : 0x00F0F7FA; // #141416 dark / #FAF7F0 light
            int borderColor = theme == AppTheme.Dark ? 0x00282424 : 0x00C7D6DD;  // #242428 dark / #DDD6C7 light
            DwmSetWindowAttribute(hwnd, DwmwaCaptionColor, ref captionColor, sizeof(int));
            DwmSetWindowAttribute(hwnd, DwmwaBorderColor, ref borderColor, sizeof(int));
        }
        catch
        {
            // Older Windows builds ignore DWMWA attributes
        }
    }
}
