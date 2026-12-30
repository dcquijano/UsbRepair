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

public interface IUsbAntivirusScanner
{
    /// <summary>
    /// Default root directory where quarantined threat files are safely isolated.
    /// </summary>
    string QuarantineRootDirectory { get; }

    /// <summary>
    /// Performs a built-in heuristic, structural, and hash-signature USB threat scan
    /// directly inside the application without requiring Windows Defender.
    /// </summary>
    Task<AntivirusScanReport> ScanVolumeAsync(
        UsbVolumeInfo volume,
        AntivirusScanMode mode,
        IProgress<AntivirusScanProgress>? progress,
        IProgress<string>? output,
        CancellationToken ct);

    /// <summary>
    /// Safely moves selected threat files from the verified USB volume root into
    /// an isolated quarantine directory with a <c>.quarantined</c> extension and JSON manifest.
    /// </summary>
    Task<AntivirusRemediationResult> QuarantineFindingsAsync(
        UsbVolumeInfo volume,
        IReadOnlyList<AntivirusThreatFinding> findings,
        IProgress<string>? output,
        CancellationToken ct);

    /// <summary>
    /// Permanently deletes selected threat files from the verified USB volume root,
    /// enforcing root-boundary, protected-folder, and reparse-point safety checks.
    /// </summary>
    Task<AntivirusRemediationResult> DeleteFindingsAsync(
        UsbVolumeInfo volume,
        IReadOnlyList<AntivirusThreatFinding> findings,
        IProgress<string>? output,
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
    /// Optionally deletes confirmed shortcut-virus <c>.lnk</c> clones flagged in <see cref="UnhidePlan.SuspiciousShortcuts"/>.
    /// </summary>
    Task<UnhideResult> ApplyUnhideAsync(
        UnhidePlan plan,
        IProgress<string> output,
        CancellationToken ct) => ApplyUnhideAsync(plan, deleteFlaggedShortcuts: false, output, ct);

    Task<UnhideResult> ApplyUnhideAsync(
        UnhidePlan plan,
        bool deleteFlaggedShortcuts,
        IProgress<string> output,
        CancellationToken ct);
}

public interface IDeviceEjector
{
    /// <summary>
    /// Safely flushes, locks, dismounts, and ejects a USB volume via Win32 storage IOCTLs
    /// so it can be physically unplugged without data corruption.
    /// </summary>
    Task<OperationResult> SafeEjectAsync(
        UsbVolumeInfo volume,
        IProgress<string> output,
        CancellationToken ct);

    /// <summary>
    /// Safely flushes, locks, and dismounts all mounted volumes sharing the same physical USB disk
    /// before issuing media eject / device eject requests.
    /// </summary>
    Task<OperationResult> SafeEjectDiskAsync(
        UsbVolumeInfo volume,
        IReadOnlyList<UsbVolumeInfo> siblingVolumes,
        IProgress<string> output,
        CancellationToken ct) => SafeEjectAsync(volume, output, ct);
}

public interface IAuthenticodeVerifier
{
    /// <summary>
    /// Verifies the Windows Authenticode digital signature of a local file using <c>WinVerifyTrust</c>.
    /// </summary>
    AuthenticodeCheckResult VerifyFile(string filePath);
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
