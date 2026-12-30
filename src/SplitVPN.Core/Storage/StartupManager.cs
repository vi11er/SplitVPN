using System.Diagnostics;

namespace SplitVPN.Core.Storage;

/// <summary>
/// Manages Windows logon autostart for an elevated (requireAdministrator) app
/// using Task Scheduler (/RL HIGHEST), since HKCU\...\Run blocks UAC apps at logon.
/// </summary>
public static class StartupManager
{
    public const string TaskName = "SplitVPN AutoStart";

    public static bool IsEnabled()
    {
        var (code, _) = RunSchtasks($"/Query /TN \"{TaskName}\"");
        return code == 0;
    }

    public static (bool Ok, string Message) SetEnabled(bool enabled, string? executablePath = null)
    {
        if (!enabled)
        {
            var (delCode, delOut) = RunSchtasks($"/Delete /TN \"{TaskName}\" /F");
            if (delCode == 0 || delOut.Contains("cannot find", StringComparison.OrdinalIgnoreCase) || delOut.Contains("не удается найти", StringComparison.OrdinalIgnoreCase))
            {
                return (true, "Автозапуск отключён");
            }
            return (false, $"Не удалось отключить автозапуск: {delOut.Trim()}");
        }

        var exe = executablePath ?? Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exe) || !File.Exists(exe))
        {
            return (false, "Не удалось определить путь к SplitVPN.exe");
        }

        var args = $"/Create /TN \"{TaskName}\" /TR \"\\\"{exe}\\\" --minimized\" /SC ONLOGON /RL HIGHEST /F";
        var (code, output) = RunSchtasks(args);
        if (code == 0)
        {
            return (true, "Автозапуск включён (Task Scheduler)");
        }
        return (false, $"Не удалось включить автозапуск: {output.Trim()}");
    }

    private static (int ExitCode, string Output) RunSchtasks(string arguments)
    {
        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = "schtasks.exe",
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            if (proc is null)
            {
                return (-1, "Не удалось запустить schtasks.exe");
            }

            var stdout = proc.StandardOutput.ReadToEnd();
            var stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(5000);
            var combined = string.IsNullOrWhiteSpace(stderr) ? stdout : $"{stdout} {stderr}";
            return (proc.ExitCode, combined);
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
    }
}
