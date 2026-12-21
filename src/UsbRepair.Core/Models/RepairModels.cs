namespace UsbRepair.Core.Models;

public sealed record SafetyCheckResult(bool IsSafe, IReadOnlyList<string> Reasons)
{
    public static SafetyCheckResult Safe() => new(true, Array.Empty<string>());

    public static SafetyCheckResult Unsafe(params string[] reasons) =>
        new(false, reasons.Length == 0 ? ["Target failed safety validation."] : reasons);

    public static SafetyCheckResult Unsafe(IReadOnlyList<string> reasons) =>
        new(false, reasons.Count == 0 ? ["Target failed safety validation."] : reasons);

    public string Summary => IsSafe ? "Safe" : string.Join("; ", Reasons);
}

public enum RepairMode
{
    /// <summary>Read-only online scan (Repair-Volume -Scan or chkdsk read-only).</summary>
    ScanOnly,

    /// <summary>Smart repair: Scan -> SpotFix -> OfflineScanAndFix (with chkdsk /x fallback).</summary>
    ScanAndFix,

    /// <summary>Force offline dismount + scan and fix (Repair-Volume -OfflineScanAndFix or chkdsk /x).</summary>
    OfflineScanAndFix,

    /// <summary>Deep bad-sector recovery (chkdsk /r /x). Strongly warns to image failing drives first.</summary>
    DeepBadSectorRecovery,
}

/// <summary>
/// Exact <c>Volume.RepairStatus</c> output values returned by <c>MSFT_Volume.Repair</c>.
/// </summary>
public enum VolumeRepairStatus : uint
{
    NoErrorsFound = 0,
    ErrorsFixed = 1,
    MinorErrorsFixedOrCleanup = 2,
    Failed = 3,
    ScanNoErrorsFound = 4,
    ScanErrorsFoundAndFixedOnline = 5,
    ScanErrorsFixedOnlineAlsoNeedSpotFix = 6,
    ScanErrorsFoundNeedSpotFix = 7,
    ScanNeedsRetry = 8,
    ScanRunning = 9,
    ScanTransientSnapshotError = 10,
    ScanFatalSnapshotError = 11,
    ScanNeedsMetaDataRetry = 12,
    NeedOfflineScanAndFix = 13,
    ScanNotSupported = 14,
    ScanFoundLeaks = 15,
    ScanFoundAndFixedLeaks = 16,
    TriageComplete = 17,
    TriageUncertain = 18,
    TriageFailed = 19,
    SalvageDone = 20,
    Unknown = uint.MaxValue,
}

public enum ChkdskOutcome
{
    NoErrors = 0,
    ErrorsFixed = 1,
    CleanupNeededOrPerformed = 2,
    CouldNotCheckOrFix = 3,
    Unknown = -1,
}

public sealed record RepairOutcome(
    bool Succeeded,
    bool UsedChkdskFallback,
    VolumeRepairStatus? StorageStatus,
    ChkdskOutcome? ChkdskStatus,
    int? ExitCode,
    string Summary,
    bool SuggestImagingFirst = false);

public enum TargetFileSystem
{
    ExFat,
    Ntfs,
    Fat32,
}

public static class TargetFileSystemExtensions
{
    public static string ToStorageName(this TargetFileSystem fs) => fs switch
    {
        TargetFileSystem.ExFat => "exFAT",
        TargetFileSystem.Ntfs => "NTFS",
        TargetFileSystem.Fat32 => "FAT32",
        _ => throw new ArgumentOutOfRangeException(nameof(fs), fs, "Unsupported file system."),
    };
}

public sealed record FormatRequest(
    DriveIdentity Target,
    TargetFileSystem FileSystem,
    string VolumeLabel,
    bool QuickFormat,
    string ConfirmationToken,
    bool AllowFat32Over32GbOverride = false,
    uint? AllocationUnitSizeBytes = null);

public sealed record WipeDiskRequest(
    DriveIdentity Target,
    TargetFileSystem FileSystem,
    string VolumeLabel,
    bool UseGpt,
    string ConfirmationToken,
    bool AllowFat32Over32GbOverride = false,
    uint? AllocationUnitSizeBytes = null);
