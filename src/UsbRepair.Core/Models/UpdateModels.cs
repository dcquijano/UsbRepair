namespace UsbRepair.Core.Models;

public enum UpdateInstallMode
{
    MsiUpgrade,
    PortableExecutableReplace,
}

public sealed record AppUpdateInfo(
    Version LatestVersion,
    string TagName,
    string ReleaseTitle,
    string ReleaseNotes,
    string ReleasePageUrl,
    string? MsiDownloadUrl,
    string? MsiFileName,
    string? ExeDownloadUrl,
    string? ExeFileName,
    string? ChecksumsDownloadUrl,
    DateTimeOffset? PublishedAtUtc);

public sealed record UpdateCheckResult(
    bool Succeeded,
    bool IsUpdateAvailable,
    Version CurrentVersion,
    AppUpdateInfo? Update,
    string Message);

public sealed record UpdateDownloadResult(
    bool Succeeded,
    UpdateInstallMode InstallMode,
    string DownloadedFilePath,
    string VerifiedSha256Hex,
    AppUpdateInfo Update,
    string Message);

public sealed record UpdateLaunchPlan(
    UpdateInstallMode InstallMode,
    string ExecutablePath,
    IReadOnlyList<string> Arguments,
    string Summary);
