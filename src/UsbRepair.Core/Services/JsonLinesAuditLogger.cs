using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;

namespace UsbRepair.Core.Services;

/// <summary>
/// Append-only JSON Lines audit logger recording every destructive or modifying action
/// with UTC timestamp, disk number, disk serial, volume GUID, command summary, and outcome.
/// Supports size-based rotation and admin-restricted ACLs under <c>%ProgramData%\UsbRepair</c>.
/// </summary>
public sealed class JsonLinesAuditLogger : IAuditLogger, IDisposable
{
    private const long DefaultMaxLogBytes = 10L * 1024 * 1024;
    private const int DefaultMaxArchiveFiles = 5;

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = false,
    };

    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly long _maxLogBytes;
    private readonly int _maxArchiveFiles;

    public string LogFilePath { get; }

    public JsonLinesAuditLogger(
        string? explicitLogFilePath = null,
        long maxLogBytes = DefaultMaxLogBytes,
        int maxArchiveFiles = DefaultMaxArchiveFiles)
    {
        LogFilePath = string.IsNullOrWhiteSpace(explicitLogFilePath)
            ? ResolveDefaultAuditLogPath()
            : Path.GetFullPath(explicitLogFilePath);
        _maxLogBytes = Math.Max(1024, maxLogBytes);
        _maxArchiveFiles = Math.Max(1, maxArchiveFiles);
    }

    public async Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(entry);

        var line = JsonSerializer.Serialize(entry, SerializerOptions) + Environment.NewLine;

        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var dir = Path.GetDirectoryName(LogFilePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            RotateIfNeeded();
            await File.AppendAllTextAsync(LogFilePath, line, Encoding.UTF8, ct).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public void Dispose()
    {
        _writeLock.Dispose();
    }

    private void RotateIfNeeded()
    {
        try
        {
            if (!File.Exists(LogFilePath))
            {
                return;
            }

            var info = new FileInfo(LogFilePath);
            if (info.Length < _maxLogBytes)
            {
                return;
            }

            var dir = info.DirectoryName;
            if (string.IsNullOrEmpty(dir))
            {
                return;
            }

            var stem = Path.GetFileNameWithoutExtension(LogFilePath);
            var ext = Path.GetExtension(LogFilePath);
            var archiveName = $"{stem}-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmssfff}{ext}";
            File.Move(LogFilePath, Path.Combine(dir, archiveName), overwrite: true);

            var archives = Directory
                .EnumerateFiles(dir, $"{stem}-*{ext}")
                .OrderByDescending(Path.GetFileName, StringComparer.OrdinalIgnoreCase)
                .Skip(_maxArchiveFiles)
                .ToList();

            foreach (var old in archives)
            {
                try
                {
                    File.Delete(old);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static string ResolveDefaultAuditLogPath()
    {
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (!string.IsNullOrWhiteSpace(programData))
        {
            var preferredDir = Path.Combine(programData, "UsbRepair");
            try
            {
                EnsureRestrictedDirectory(preferredDir);
                var logPath = Path.Combine(preferredDir, "audit.jsonl");

                // Probe directory writeability without leaving behind an empty audit.jsonl file.
                var probe = Path.Combine(preferredDir, $".probe-{Guid.NewGuid():N}");
                try
                {
                    using (new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                    }
                }
                finally
                {
                    if (File.Exists(probe))
                    {
                        File.Delete(probe);
                    }
                }

                return logPath;
            }
            catch (UnauthorizedAccessException)
            {
            }
            catch (IOException)
            {
            }
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var fallbackDir = Path.Combine(
            string.IsNullOrWhiteSpace(localAppData) ? AppContext.BaseDirectory : localAppData,
            "UsbRepair");
        return Path.Combine(fallbackDir, "audit.jsonl");
    }

    private static void EnsureRestrictedDirectory(string path)
    {
        var dirInfo = Directory.CreateDirectory(path);
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            if (!principal.IsInRole(WindowsBuiltInRole.Administrator))
            {
                return;
            }

            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                inherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl,
                inherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.ReadAndExecute,
                inherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            dirInfo.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or InvalidOperationException or PlatformNotSupportedException)
        {
        }
    }
}
