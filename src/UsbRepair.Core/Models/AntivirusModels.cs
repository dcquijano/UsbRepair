namespace UsbRepair.Core.Models;

public enum AntivirusScanMode
{
    Quick,
    FullDeep,
}

public enum ThreatSeverity
{
    Low,
    Medium,
    High,
    Critical,
}

public enum ThreatCategory
{
    Autorun,
    ShortcutVirus,
    DoubleExtension,
    HiddenExecutable,
    DisguisedExecutable,
    SuspiciousScript,
    KnownSignature,
    EicarTestFile,
}

public enum AntivirusVerdict
{
    Clean,
    Suspicious,
    ThreatsDetected,
}

public sealed record AntivirusThreatFinding(
    string FullPath,
    string RelativePath,
    ThreatCategory Category,
    ThreatSeverity Severity,
    string ThreatName,
    string Reason,
    string Recommendation,
    long FileSizeBytes,
    string? Sha256Hex,
    bool IsHiddenOrSystem);

public sealed record AntivirusScanProgress(
    string CurrentPath,
    int FilesScanned,
    int ThreatsFound,
    long BytesScanned,
    double PercentEstimate);

public sealed record AntivirusScanReport(
    DriveIdentity Target,
    string VolumeRoot,
    AntivirusScanMode Mode,
    AntivirusVerdict Verdict,
    int FilesScanned,
    int DirectoriesScanned,
    int SkippedCount,
    long BytesScanned,
    TimeSpan Duration,
    IReadOnlyList<AntivirusThreatFinding> Findings,
    MalwareScanResult? DefenderResult,
    string Summary,
    int CustomSignaturesLoaded = 0);

public sealed record AntivirusRemediationResult(
    int SucceededCount,
    int SkippedCount,
    int FailedCount,
    string? QuarantineDirectory,
    IReadOnlyList<string> Errors,
    string Summary);

public sealed record QuarantineManifestEntry(
    DateTimeOffset QuarantinedAtUtc,
    string OriginalPath,
    string QuarantineFileName,
    string ThreatName,
    ThreatSeverity Severity,
    ThreatCategory Category,
    string Reason,
    string? Sha256Hex,
    uint DiskNumber,
    string DiskSerial);
