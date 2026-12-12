using UsbRepair.Core.Models;

namespace UsbRepair.Core.Interfaces;

/// <summary>
/// Checks GitHub Releases for newer versions of USB Repair Tool, downloads and SHA-256 verifies
/// the MSI installer or portable executable, and prepares a safe elevation-preserving update launch.
/// </summary>
public interface IAppUpdater
{
    Task<UpdateCheckResult> CheckForUpdatesAsync(Version currentVersion, CancellationToken ct = default);

    Task<UpdateDownloadResult> DownloadAndVerifyUpdateAsync(
        AppUpdateInfo update,
        bool preferMsi,
        IProgress<string> output,
        IProgress<double>? percentProgress,
        CancellationToken ct = default);

    UpdateLaunchPlan PrepareInstallLaunch(
        UpdateDownloadResult downloaded,
        string currentProcessPath,
        int currentProcessId);

    void LaunchUpdate(UpdateLaunchPlan plan);
}
