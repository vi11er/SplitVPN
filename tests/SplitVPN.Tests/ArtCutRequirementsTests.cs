using SplitVPN.Core.Models;
using SplitVPN.Core.Networking;
using SplitVPN.Core.Storage;
using Xunit;

namespace SplitVPN.Tests;

public sealed class ArtCutRequirementsTests
{
    [Fact]
    public void SettingsStore_RoundTrips_AppTheme()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "SplitVPN_ThemeTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new SettingsStore(tempDir);
            var settings = DefaultPresets.CreateDefaultSettings();
            Assert.Equal(AppTheme.Dark, settings.Theme);

            settings.Theme = AppTheme.Light;
            settings.LaunchAtStartup = true;
            settings.AutoConnectOnStartup = true;
            settings.StartMinimized = true;
            settings.FallbackDnsServer = "77.88.8.8";
            store.Save(settings);

            var loaded = store.Load();
            Assert.Equal(AppTheme.Light, loaded.Theme);
            Assert.True(loaded.LaunchAtStartup);
            Assert.True(loaded.AutoConnectOnStartup);
            Assert.True(loaded.StartMinimized);
            Assert.Equal("77.88.8.8", loaded.FallbackDnsServer);

            loaded.Theme = AppTheme.Dark;
            store.Save(loaded);
            Assert.Equal(AppTheme.Dark, store.Load().Theme);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public void ProcessConnectionTracker_IsIdle_WhenNoEnabledAppRules()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "SplitVPN_IdleTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            var routeMgr = new WinIpRouteManager(tempDir);
            using var tracker = new ProcessConnectionTracker(
                routeMgr,
                _ => { },
                _ => { },
                (_, _) => { });

            var settings = DefaultPresets.CreateDefaultSettings();
            settings.AppRules.Clear();
            tracker.Start(settings);
            Assert.False(tracker.IsTimerActive);

            settings.AppRules.Add(new AppRule { ExeName = "game.exe", Enabled = false });
            tracker.UpdateSettings(settings);
            Assert.False(tracker.IsTimerActive);

            settings.AppRules[0].Enabled = true;
            tracker.UpdateSettings(settings);
            Assert.True(tracker.IsTimerActive);

            settings.AppRules[0].Enabled = false;
            tracker.UpdateSettings(settings);
            Assert.False(tracker.IsTimerActive);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }
}
