using System.Text.Json;
using System.Text.Json.Serialization;
using SplitVPN.Core.Models;

namespace SplitVPN.Core.Storage;

public sealed class SettingsStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public string DataDirectory { get; }
    public string SettingsFilePath { get; }
    public string CacheDirectory { get; }

    public SettingsStore(string? dataDirectory = null)
    {
        DataDirectory = dataDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "SplitVPN");
        SettingsFilePath = Path.Combine(DataDirectory, "settings.json");
        CacheDirectory = Path.Combine(DataDirectory, "cache");
    }

    public AppSettings Load()
    {
        try
        {
            if (!File.Exists(SettingsFilePath))
            {
                var defaults = DefaultPresets.CreateDefaultSettings();
                Save(defaults);
                return defaults;
            }

            var json = File.ReadAllText(SettingsFilePath);
            var settings = JsonSerializer.Deserialize<AppSettings>(json, JsonOptions);
            if (settings is null)
            {
                return DefaultPresets.CreateDefaultSettings();
            }

            settings.Profiles ??= [];
            settings.GamingAsns ??= DefaultPresets.CreateDefaultGamingAsns();
            settings.DomainRules ??= DefaultPresets.CreateDefaultDomainRules();
            settings.CidrRules ??= [];
            settings.AppRules ??= [];
            return settings;
        }
        catch
        {
            return DefaultPresets.CreateDefaultSettings();
        }
    }

    public void Save(AppSettings settings)
    {
        Directory.CreateDirectory(DataDirectory);
        var tmpPath = SettingsFilePath + ".tmp";
        var json = JsonSerializer.Serialize(settings, JsonOptions);
        File.WriteAllText(tmpPath, json);
        File.Move(tmpPath, SettingsFilePath, overwrite: true);
    }
}
