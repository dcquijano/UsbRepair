using UsbRepair.Core.Models;

namespace UsbRepair.Core.Interfaces;

public interface IMalwareScanner
{
    /// <summary>
    /// Runs Windows Defender custom scan (<c>MpCmdRun.exe -Scan -ScanType 3 -File X:\</c>)
    /// on the target volume root before unhiding files.
    /// </summary>
    Task<MalwareScanResult> ScanVolumeAsync(
        UsbVolumeInfo volume,
        IProgress<string> output,
        CancellationToken ct);
}

public interface IUnhideService
{
    /// <summary>
    /// Builds a preview of user files/folders that have Hidden or System attributes set,
    /// explicitly skipping protected Windows metadata directories (<c>System Volume Information</c>,
    /// <c>$RECYCLE.BIN</c>) and flagging suspicious shortcut-virus <c>.lnk</c> artifacts.
    /// </summary>
    Task<UnhidePlan> BuildPreviewAsync(
        UsbVolumeInfo volume,
        IProgress<string> output,
        CancellationToken ct);

    /// <summary>
    /// Applies the previously previewed attribute cleanup safely, skipping protected directories.
    /// </summary>
    Task<UnhideResult> ApplyUnhideAsync(
        UnhidePlan plan,
        IProgress<string> output,
        CancellationToken ct);
}

public interface IDiskImager
{
    /// <summary>
    /// Creates a sector-by-sector raw image of a USB disk or volume before risky repair operations,
    /// falling back to single-sector reads on I/O errors, zero-filling unreadable sectors,
    /// and writing a bad-sector offset log.
    /// </summary>
    Task<DiskImageResult> CreateImageAsync(
        UsbVolumeInfo volume,
        DiskImageRequest request,
        IProgress<string> output,
        IProgress<double>? percentProgress,
        CancellationToken ct);
}

public interface IAuditLogger
{
    string LogFilePath { get; }
    Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default);
}
