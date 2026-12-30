using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SplitVPN.Core.Storage;

public sealed record StoredCredentials(string Username, string Password);

public sealed class CredentialStore
{
    private readonly string _credsFilePath;
    private readonly object _lock = new();

    public CredentialStore(string? dataDirectory = null)
    {
        var dir = dataDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "SplitVPN");
        _credsFilePath = Path.Combine(dir, "creds.dat");
    }

    public void Save(string profileId, string username, string password)
    {
        lock (_lock)
        {
            var map = LoadMapUnsafe();
            map[profileId] = new StoredCredentials(username, password);
            SaveMapUnsafe(map);
        }
    }

    public StoredCredentials? Get(string profileId)
    {
        lock (_lock)
        {
            var map = LoadMapUnsafe();
            return map.TryGetValue(profileId, out var creds) ? creds : null;
        }
    }

    public void Remove(string profileId)
    {
        lock (_lock)
        {
            var map = LoadMapUnsafe();
            if (map.Remove(profileId))
            {
                SaveMapUnsafe(map);
            }
        }
    }

    private Dictionary<string, StoredCredentials> LoadMapUnsafe()
    {
        try
        {
            if (!File.Exists(_credsFilePath))
            {
                return new Dictionary<string, StoredCredentials>();
            }

            var protectedBytes = File.ReadAllBytes(_credsFilePath);
            var rawBytes = ProtectedData.Unprotect(protectedBytes, null, DataProtectionScope.CurrentUser);
            var json = Encoding.UTF8.GetString(rawBytes);
            return JsonSerializer.Deserialize<Dictionary<string, StoredCredentials>>(json)
                   ?? new Dictionary<string, StoredCredentials>();
        }
        catch
        {
            return new Dictionary<string, StoredCredentials>();
        }
    }

    private void SaveMapUnsafe(Dictionary<string, StoredCredentials> map)
    {
        var dir = Path.GetDirectoryName(_credsFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var json = JsonSerializer.Serialize(map);
        var rawBytes = Encoding.UTF8.GetBytes(json);
        var protectedBytes = ProtectedData.Protect(rawBytes, null, DataProtectionScope.CurrentUser);
        var tmp = _credsFilePath + ".tmp";
        File.WriteAllBytes(tmp, protectedBytes);
        File.Move(tmp, _credsFilePath, overwrite: true);
    }
}
