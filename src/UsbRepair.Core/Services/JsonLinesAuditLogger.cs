using System.Text;
using System.Text.Json;
using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;

namespace UsbRepair.Core.Services;

/// <summary>
/// Append-only JSON Lines audit logger recording every destructive or modifying action
/// with UTC timestamp, disk number, disk serial, volume GUID, command summary, and outcome.
/// </summary>
public sealed class JsonLinesAuditLogger : IAuditLogger, IDisposable
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = false,
    };

    private readonly SemaphoreSlim _writeLock = new(1, 1);

    public string LogFilePath { get; }

    public JsonLinesAuditLogger(string? explicitLogFilePath = null)
    {
        LogFilePath = string.IsNullOrWhiteSpace(explicitLogFilePath)
            ? ResolveDefaultAuditLogPath()
            : Path.GetFullPath(explicitLogFilePath);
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

    private static string ResolveDefaultAuditLogPath()
    {
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (!string.IsNullOrWhiteSpace(programData))
        {
            var preferredDir = Path.Combine(programData, "UsbRepair");
            try
            {
                Directory.CreateDirectory(preferredDir);
                var probe = Path.Combine(preferredDir, "audit.jsonl");
                using (new FileStream(probe, FileMode.OpenOrCreate, FileAccess.Write, FileShare.ReadWrite))
                {
                }

                return probe;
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
}
