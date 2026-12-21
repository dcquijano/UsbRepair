namespace UsbRepair.Core.Models;

public enum MalwareScanStatus
{
    Clean,
    ThreatsDetectedAndRemediated,
    ThreatsDetected,
    ScannerUnavailable,
    Error,
    Cancelled,
}

public sealed record MalwareScanResult(
    MalwareScanStatus Status,
    int? ExitCode,
    string ScannerPath,
    string Summary);

public sealed record UnhidePreviewItem(
    string FullPath,
    string RelativePath,
    bool IsDirectory,
    FileAttributes CurrentAttributes,
    FileAttributes ProposedAttributes,
    bool HasSuspiciousShortcutSibling);

public sealed record UnhidePlan(
    DriveIdentity Target,
    string VolumeRoot,
    IReadOnlyList<UnhidePreviewItem> ItemsToUnhide,
    IReadOnlyList<string> SkippedProtectedPaths,
    IReadOnlyList<string> SuspiciousShortcuts)
{
    public bool HasChanges => ItemsToUnhide.Count > 0;
}

public sealed record UnhideResult(
    int ModifiedCount,
    int SkippedCount,
    int FailedCount,
    IReadOnlyList<string> Errors,
    int DeletedShortcutsCount = 0);

public sealed record DiskImageRequest(
    DriveIdentity Target,
    string DestinationImagePath,
    string? BadSectorLogPath = null,
    int ChunkSizeBytes = 1024 * 1024,
    bool ImageWholeDisk = true,
    bool ResumeFromExisting = false,
    IReadOnlyCollection<char>? AdditionalBlockedDriveLetters = null,
    IReadOnlyCollection<string>? AdditionalVolumeGuidsToLock = null,
    bool TwoPassRescue = true,
    bool ComputeSha256AfterCompletion = false);

public sealed record DiskImageResult(
    bool Succeeded,
    bool CompletedWithBadSectors,
    ulong TotalBytes,
    ulong BytesCopied,
    int BadSectorCount,
    IReadOnlyList<ulong> BadSectorOffsets,
    string ImagePath,
    string BadSectorLogPath,
    string Summary,
    bool ResumedFromCheckpoint = false,
    bool VolumeLockedForImaging = false,
    string? ImageSha256Hex = null,
    int RecoveredOnSecondPassCount = 0);

public enum AuthenticodeStatus
{
    ValidSignature,
    NotSigned,
    InvalidOrUntrusted,
}

public sealed record AuthenticodeCheckResult(
    AuthenticodeStatus Status,
    string Summary,
    string? SignerSubject = null,
    string? SignerThumbprint = null);

public sealed record AuditLogEntry(
    DateTimeOffset TimestampUtc,
    string Action,
    uint DiskNumber,
    string DiskUniqueId,
    string DiskSerial,
    string? VolumeGuid,
    string? DriveLetter,
    string CommandSummary,
    string Outcome,
    string? Details = null);

public sealed record OperationResult(
    bool Succeeded,
    bool Cancelled,
    string Message)
{
    public static OperationResult Ok(string message) => new(true, false, message);
    public static OperationResult Fail(string message) => new(false, false, message);
    public static OperationResult WasCancelled(string message = "Operation cancelled by user.") => new(false, true, message);

    public static OperationResult<T> Ok<T>(T value, string message) => new(true, false, message, value);
    public static OperationResult<T> Fail<T>(string message, T? value = default) => new(false, false, message, value);
    public static OperationResult<T> WasCancelled<T>(string message = "Operation cancelled by user.") => new(false, true, message, default);
}

public sealed record OperationResult<T>(
    bool Succeeded,
    bool Cancelled,
    string Message,
    T? Value);
