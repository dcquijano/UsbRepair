using System.Reflection;
using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;
using UsbRepair.Core.Services;

namespace UsbRepair.App.Presenters;

/// <summary>
/// Thin, testable MVP presenter orchestrating all UI actions asynchronously without DoEvents.
/// Uses <see cref="IProgress{T}"/> and <see cref="CancellationTokenSource"/> for responsive progress and cancellation.
/// </summary>
public sealed class MainPresenter : IDisposable
{
    private readonly IMainView _view;
    private readonly RepairService _repairService;
    private readonly IAppUpdater? _appUpdater;
    private readonly Version _currentVersion;
    private readonly Func<string> _currentProcessPathProvider;
    private readonly Func<int> _currentProcessIdProvider;
    private readonly IProgress<string> _logProgress;
    private readonly IProgress<double> _percentProgress;

    private CancellationTokenSource? _activeOperationCts;
    private bool _isBusy;

    public MainPresenter(
        IMainView view,
        RepairService repairService,
        IProgress<string>? logProgress = null,
        IProgress<double>? percentProgress = null,
        IAppUpdater? appUpdater = null,
        Version? currentVersion = null,
        Func<string>? currentProcessPathProvider = null,
        Func<int>? currentProcessIdProvider = null)
    {
        ArgumentNullException.ThrowIfNull(view);
        ArgumentNullException.ThrowIfNull(repairService);

        _view = view;
        _repairService = repairService;
        _appUpdater = appUpdater;
        _currentVersion = currentVersion ?? ResolveAssemblyVersion();
        _currentProcessPathProvider = currentProcessPathProvider ?? (() => Environment.ProcessPath ?? string.Empty);
        _currentProcessIdProvider = currentProcessIdProvider ?? (() => Environment.ProcessId);
        _logProgress = logProgress ?? new Progress<string>(_view.AppendLog);
        _percentProgress = percentProgress ?? new Progress<double>(pct => _view.SetProgress(pct));
    }

    public bool IsBusy => _isBusy;

    public async Task OnLoadAsync()
    {
        _view.SetAuditLogPath(_repairService.AuditLogPath);
        await OnRefreshClickedAsync().ConfigureAwait(true);

        if (_appUpdater is not null)
        {
            _ = CheckForUpdatesSilentlyAsync();
        }
    }

    public async Task OnCheckUpdatesClickedAsync()
    {
        if (_isBusy)
        {
            return;
        }

        if (_appUpdater is null)
        {
            _view.ShowWarning("Updater Unavailable", "Auto-update service is not configured.");
            return;
        }

        await RunGuardedAsync("Checking GitHub Releases for updates...", async ct =>
        {
            var check = await _appUpdater.CheckForUpdatesAsync(_currentVersion, ct).ConfigureAwait(true);
            _logProgress.Report($"[Updater] {check.Message}");

            if (!check.Succeeded)
            {
                _view.SetStatus(check.Message);
                _view.ShowWarning("Update Check Failed", check.Message);
                return;
            }

            if (!check.IsUpdateAvailable || check.Update is null)
            {
                _view.SetStatus(check.Message);
                _view.ShowInfo("Up To Date", check.Message);
                return;
            }

            var processPath = _currentProcessPathProvider();
            var preferMsi = GitHubAppUpdater.IsMsiInstalledProcess(processPath) &&
                            !string.IsNullOrWhiteSpace(check.Update.MsiDownloadUrl);

            if (!_view.ConfirmInstallUpdate(_currentVersion, check.Update, preferMsi))
            {
                _logProgress.Report("[Updater] User postponed installing the update.");
                _view.SetStatus("Update postponed.");
                return;
            }

            _view.SetStatus($"Downloading v{check.Update.LatestVersion}...");
            var download = await _appUpdater
                .DownloadAndVerifyUpdateAsync(check.Update, preferMsi, _logProgress, _percentProgress, ct)
                .ConfigureAwait(true);

            if (!download.Succeeded)
            {
                _view.SetStatus(download.Message);
                _view.ShowError("Update Download Failed", download.Message);
                return;
            }

            var launchPlan = _appUpdater.PrepareInstallLaunch(download, processPath, _currentProcessIdProvider());
            _logProgress.Report($"[Updater] {launchPlan.Summary}");
            _appUpdater.LaunchUpdate(launchPlan);

            _view.SetStatus($"Launching v{check.Update.LatestVersion} updater...");
            _view.RequestApplicationExit();
        }, indeterminateProgress: false).ConfigureAwait(true);
    }

    public async Task OnRefreshClickedAsync()
    {
        if (_isBusy)
        {
            return;
        }

        await RunGuardedAsync("Enumerating USB drives via Windows Storage API...", async ct =>
        {
            var volumes = await _repairService.ListSafeUsbVolumesAsync(ct).ConfigureAwait(true);
            _view.SetVolumes(volumes);
            _logProgress.Report($"[Discovery] Found {volumes.Count} safe USB volume(s).");
            _view.SetStatus(volumes.Count == 0
                ? "No safe USB drives detected. Insert a USB drive (auto-detects on plug-in) or click Refresh."
                : $"Ready. {volumes.Count} USB volume(s) detected.");
        }).ConfigureAwait(true);
    }

    /// <summary>
    /// Called by <c>WM_DEVICECHANGE</c> debounce when a USB device is inserted or removed.
    /// Safely ignored while an operation is actively running.
    /// </summary>
    public async Task OnDeviceTopologyChangedAsync()
    {
        if (_isBusy)
        {
            return;
        }

        _logProgress.Report("[Auto-Detect] USB device arrival/removal detected — refreshing drive list...");
        await OnRefreshClickedAsync().ConfigureAwait(true);
    }

    public async Task OnClearReadOnlyClickedAsync()
    {
        var selected = RequireSelectedVolume();
        if (selected is null || _isBusy)
        {
            return;
        }

        var identity = selected.ToIdentity();
        await RunGuardedAsync($"Clearing Read-Only attribute on Disk {selected.DiskNumber}...", async ct =>
        {
            var result = await _repairService.ClearReadOnlyAttributeAsync(identity, _logProgress, ct).ConfigureAwait(true);
            if (result.Cancelled)
            {
                _view.SetStatus("Clear Read-Only cancelled.");
                return;
            }

            _view.SetStatus(result.Message);
            if (result.Succeeded)
            {
                _view.ShowInfo("Read-Only Cleared", result.Message);
            }
            else
            {
                _view.ShowWarning("Disk Remains Read-Only", result.Message);
            }
        }, refreshAfter: true).ConfigureAwait(true);
    }

    public async Task OnSafeEjectClickedAsync()
    {
        var selected = RequireSelectedVolume();
        if (selected is null || _isBusy)
        {
            return;
        }

        var identity = selected.ToIdentity();
        await RunGuardedAsync($"Safely ejecting {selected.DriveSelector ?? $"Disk {selected.DiskNumber}"}...", async ct =>
        {
            var result = await _repairService.SafeEjectAsync(identity, _logProgress, ct).ConfigureAwait(true);
            if (result.Cancelled)
            {
                _view.SetStatus("Safe eject cancelled.");
                return;
            }

            _view.SetStatus(result.Message);
            if (result.Succeeded)
            {
                _view.ShowInfo("Safe to Remove", result.Message);
            }
            else
            {
                _view.ShowWarning("Safe Eject Blocked", result.Message);
            }
        }, refreshAfter: true).ConfigureAwait(true);
    }

    public void OnExportReportClicked()
    {
        var path = _view.PromptExportReportPath();
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        try
        {
            var sb = new System.Text.StringBuilder();
            var ci = System.Globalization.CultureInfo.InvariantCulture;
            sb.AppendLine(ci, $"USB Repair Tool v{_currentVersion} — Technician Diagnostic Report");
            sb.AppendLine(ci, $"Generated: {DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}");
            sb.AppendLine(ci, $"Audit Log: {_repairService.AuditLogPath}");
            sb.AppendLine(new string('=', 76));
            sb.AppendLine("Detected USB Volumes:");
            if (_view.DisplayedVolumes.Count == 0)
            {
                sb.AppendLine("  (None)");
            }
            else
            {
                foreach (var v in _view.DisplayedVolumes)
                {
                    sb.AppendLine(ci, $"  - {v.FormatSummary()} | ReadOnly={v.IsReadOnly} | BitLocker={v.BitLockerStatus} | GUID={v.VolumeGuid ?? "(none)"}");
                }
            }

            sb.AppendLine(new string('=', 76));
            sb.AppendLine("Operation Output:");
            sb.AppendLine(_view.CurrentLogText);

            File.WriteAllText(path, sb.ToString(), System.Text.Encoding.UTF8);
            _logProgress.Report($"[Report] Exported diagnostic report to '{path}'.");
            _view.ShowInfo("Report Exported", $"Diagnostic report saved to:\n{path}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _view.ShowError("Export Failed", $"Could not write report: {ex.Message}");
        }
    }

    public void OnOpenAuditLogClicked()
    {
        _view.OpenAuditLogViewer(_repairService.AuditLogPath);
    }

    public void OnOpenAntivirusClicked()
    {
        if (_isBusy)
        {
            return;
        }

        _view.OpenAntivirusScanner(_repairService, _view.DisplayedVolumes, _view.SelectedVolume);
    }

    public async Task OnScanClickedAsync(RepairMode mode = RepairMode.ScanAndFix)
    {
        var selected = RequireSelectedVolume();
        if (selected is null || _isBusy)
        {
            return;
        }

        if (mode == RepairMode.DeepBadSectorRecovery)
        {
            if (!_view.ConfirmDeepBadSectorRecovery(selected))
            {
                _logProgress.Report("[Repair] Deep bad-sector scan cancelled by user before starting.");
                return;
            }
        }

        var identity = selected.ToIdentity();
        await RunGuardedAsync($"Running {mode} on {selected.DriveSelector ?? $"Disk {selected.DiskNumber}"}...", async ct =>
        {
            var result = await _repairService.RepairVolumeAsync(identity, mode, _logProgress, ct).ConfigureAwait(true);
            if (result.Cancelled)
            {
                _view.SetStatus("Repair cancelled.");
                return;
            }

            if (result.Succeeded)
            {
                _view.SetStatus(result.Message);
                _view.ShowInfo("Repair Complete", result.Message);
            }
            else
            {
                _view.SetStatus(result.Message);
                if (result.Value?.SuggestImagingFirst == true && _view.ConfirmImageBeforeRepairOffer(selected))
                {
                    await ExecuteImagingFlowAsync(selected, ct).ConfigureAwait(true);
                }
                else
                {
                    _view.ShowWarning("Repair Reported Issues", result.Message);
                }
            }
        }, refreshAfter: true).ConfigureAwait(true);
    }

    public async Task OnImageClickedAsync()
    {
        var selected = RequireSelectedVolume();
        if (selected is null || _isBusy)
        {
            return;
        }

        await RunGuardedAsync($"Imaging Disk {selected.DiskNumber}...", async ct =>
        {
            await ExecuteImagingFlowAsync(selected, ct).ConfigureAwait(true);
        }, indeterminateProgress: false).ConfigureAwait(true);
    }

    public async Task OnMalwareScanClickedAsync()
    {
        var selected = RequireSelectedVolume();
        if (selected is null || _isBusy)
        {
            return;
        }

        var identity = selected.ToIdentity();
        await RunGuardedAsync($"Scanning {selected.DriveSelector ?? $"Disk {selected.DiskNumber}"} with Windows Defender...", async ct =>
        {
            var result = await _repairService.ScanMalwareAsync(identity, _logProgress, ct).ConfigureAwait(true);
            if (result.Cancelled)
            {
                _view.SetStatus("Malware scan cancelled.");
                return;
            }

            _view.SetStatus(result.Message);
            if (result.Succeeded)
            {
                _view.ShowInfo("Malware Scan", result.Message);
            }
            else
            {
                _view.ShowWarning("Malware Scan", result.Message);
            }
        }).ConfigureAwait(true);
    }

    public async Task OnUnhideClickedAsync()
    {
        var selected = RequireSelectedVolume();
        if (selected is null || _isBusy)
        {
            return;
        }

        var identity = selected.ToIdentity();
        await RunGuardedAsync($"Running Defender pre-scan and building unhide preview...", async ct =>
        {
            var prepResult = await _repairService
                .PrepareUnhideAsync(identity, runMalwareScanFirst: true, _logProgress, ct)
                .ConfigureAwait(true);

            if (prepResult.Cancelled)
            {
                _view.SetStatus("Unhide cancelled.");
                return;
            }

            if (!prepResult.Succeeded || prepResult.Value is null)
            {
                _view.SetStatus(prepResult.Message);
                _view.ShowWarning("Unhide", prepResult.Message);
                return;
            }

            var prep = prepResult.Value;
            if (!prep.Plan.HasChanges && prep.Plan.SuspiciousShortcuts.Count == 0)
            {
                _view.SetStatus("No hidden/system user files found.");
                _view.ShowInfo("Unhide", "No hidden or system user files were found on this USB drive.");
                return;
            }

            var confirm = _view.ConfirmUnhidePlan(prep);
            if (!confirm.Confirmed)
            {
                _logProgress.Report("[Unhide] User declined applying attribute changes after preview.");
                _view.SetStatus("Unhide cancelled after preview.");
                return;
            }

            var applyResult = await _repairService
                .ApplyUnhideAsync(prep.Plan, confirm.DeleteFlaggedShortcuts, _logProgress, ct)
                .ConfigureAwait(true);

            if (applyResult.Cancelled)
            {
                _view.SetStatus("Unhide apply cancelled.");
                return;
            }

            _view.SetStatus(applyResult.Message);
            if (applyResult.Succeeded)
            {
                _view.ShowInfo("Unhide Complete", applyResult.Message);
            }
            else
            {
                _view.ShowWarning("Unhide", applyResult.Message);
            }
        }).ConfigureAwait(true);
    }

    public async Task OnFormatClickedAsync()
    {
        var selected = RequireSelectedVolume();
        if (selected is null || _isBusy)
        {
            return;
        }

        var dialogResult = _view.PromptFormatConfirmation(selected);
        if (dialogResult is null)
        {
            _logProgress.Report("[Format] Cancelled by user in confirmation dialog.");
            return;
        }

        var request = new FormatRequest(
            Target: selected.ToIdentity(),
            FileSystem: dialogResult.FileSystem,
            VolumeLabel: dialogResult.VolumeLabel,
            QuickFormat: dialogResult.QuickFormat,
            ConfirmationToken: dialogResult.ConfirmationToken,
            AllocationUnitSizeBytes: dialogResult.AllocationUnitSizeBytes);

        await RunGuardedAsync($"Formatting {selected.DriveSelector ?? $"Disk {selected.DiskNumber}"} as {dialogResult.FileSystem.ToStorageName()}...", async ct =>
        {
            var result = await _repairService.FormatVolumeAsync(request, _logProgress, ct).ConfigureAwait(true);
            if (result.Cancelled)
            {
                _view.SetStatus("Format cancelled.");
                return;
            }

            _view.SetStatus(result.Message);
            if (result.Succeeded)
            {
                _view.ShowInfo("Format Complete", result.Message);
            }
            else
            {
                _view.ShowError("Format Failed", result.Message);
            }
        }, refreshAfter: true).ConfigureAwait(true);
    }

    public async Task OnWipeClickedAsync()
    {
        var selected = RequireSelectedVolume();
        if (selected is null || _isBusy)
        {
            return;
        }

        var dialogResult = _view.PromptWipeConfirmation(selected);
        if (dialogResult is null)
        {
            _logProgress.Report("[Wipe] Cancelled by user in confirmation dialog.");
            return;
        }

        var request = new WipeDiskRequest(
            Target: selected.ToIdentity(),
            FileSystem: dialogResult.FileSystem,
            VolumeLabel: dialogResult.VolumeLabel,
            UseGpt: dialogResult.UseGpt,
            ConfirmationToken: dialogResult.ConfirmationToken,
            AllocationUnitSizeBytes: dialogResult.AllocationUnitSizeBytes);

        await RunGuardedAsync($"Wiping and reinitializing Disk {selected.DiskNumber}...", async ct =>
        {
            var result = await _repairService.WipeAndFormatDiskAsync(request, _logProgress, ct).ConfigureAwait(true);
            if (result.Cancelled)
            {
                _view.SetStatus("Disk wipe cancelled.");
                return;
            }

            _view.SetStatus(result.Message);
            if (result.Succeeded)
            {
                _view.ShowInfo("Disk Wipe Complete", result.Message);
            }
            else
            {
                _view.ShowError("Disk Wipe Failed", result.Message);
            }
        }, refreshAfter: true).ConfigureAwait(true);
    }

    public void OnCancelClicked()
    {
        var cts = _activeOperationCts;
        if (cts is null || cts.IsCancellationRequested)
        {
            return;
        }

        _logProgress.Report("[Cancel] Cancellation requested — terminating active operation...");
        _view.SetStatus("Cancelling...");
        cts.Cancel();
    }

    public void Dispose()
    {
        _activeOperationCts?.Cancel();
        _activeOperationCts?.Dispose();
        _activeOperationCts = null;
    }

    private async Task ExecuteImagingFlowAsync(UsbVolumeInfo selected, CancellationToken ct)
    {
        var destPath = _view.PromptSaveImagePath(selected);
        if (string.IsNullOrWhiteSpace(destPath))
        {
            _logProgress.Report("[Imaging] Cancelled by user (no destination selected).");
            return;
        }

        var imageWholeDisk = string.IsNullOrWhiteSpace(selected.VolumeGuid) || _view.ConfirmImageWholeDisk(selected);

        var resumeExisting = File.Exists(destPath) &&
                             File.Exists(destPath + ".badsectors.log") &&
                             _view.ConfirmResumeExistingImage(destPath);

        var request = new DiskImageRequest(
            Target: selected.ToIdentity(),
            DestinationImagePath: destPath,
            ImageWholeDisk: imageWholeDisk,
            ResumeFromExisting: resumeExisting,
            TwoPassRescue: true,
            ComputeSha256AfterCompletion: true);

        var result = await _repairService
            .CreateDiskImageAsync(request, _logProgress, _percentProgress, ct)
            .ConfigureAwait(true);

        if (result.Cancelled)
        {
            _view.SetStatus("Imaging cancelled.");
            return;
        }

        _view.SetStatus(result.Message);
        if (result.Succeeded)
        {
            if (result.Value?.CompletedWithBadSectors == true)
            {
                _view.ShowWarning("Image Completed With Bad Sectors", result.Message);
            }
            else
            {
                _view.ShowInfo("Image Complete", result.Message);
            }
        }
        else
        {
            _view.ShowError("Imaging Failed", result.Message);
        }
    }

    private async Task CheckForUpdatesSilentlyAsync()
    {
        if (_appUpdater is null)
        {
            return;
        }

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var check = await _appUpdater.CheckForUpdatesAsync(_currentVersion, cts.Token).ConfigureAwait(true);
            if (check.Succeeded && check.IsUpdateAvailable && check.Update is not null)
            {
                _logProgress.Report(
                    $"[Updater] New version available: v{check.Update.LatestVersion} (current: v{check.CurrentVersion}). Click 'Check Updates' to download and install.");
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Startup update check is best-effort and must never interrupt offline USB recovery.
        }
    }

    private static Version ResolveAssemblyVersion()
    {
        var info = typeof(MainPresenter).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;

        if (GitHubAppUpdater.TryParseSemanticVersion(info, out var parsed))
        {
            return parsed;
        }

        var asmVer = typeof(MainPresenter).Assembly.GetName().Version;
        return asmVer is not null
            ? new Version(Math.Max(0, asmVer.Major), Math.Max(0, asmVer.Minor), Math.Max(0, asmVer.Build))
            : new Version(1, 0, 0);
    }

    private UsbVolumeInfo? RequireSelectedVolume()
    {
        var selected = _view.SelectedVolume;
        if (selected is null)
        {
            _view.ShowWarning("No Drive Selected", "Select a USB drive from the list first.");
            return null;
        }

        return selected;
    }

    private async Task RunGuardedAsync(
        string busyText,
        Func<CancellationToken, Task> action,
        bool refreshAfter = false,
        bool indeterminateProgress = true)
    {
        if (_isBusy)
        {
            return;
        }

        _isBusy = true;
        _activeOperationCts?.Dispose();
        _activeOperationCts = new CancellationTokenSource();
        var ct = _activeOperationCts.Token;

        _view.SetBusy(true, busyText);
        _view.SetProgress(indeterminateProgress ? null : 0.0);

        try
        {
            await action(ct).ConfigureAwait(true);
        }
        catch (OperationCanceledException)
        {
            _logProgress.Report("[Status] Operation cancelled.");
            _view.SetStatus("Operation cancelled.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _logProgress.Report($"[Error] {ex.Message}");
            _view.SetStatus($"Error: {ex.Message}");
            _view.ShowError("Operation Error", ex.Message);
        }
        finally
        {
            _activeOperationCts?.Dispose();
            _activeOperationCts = null;
            _isBusy = false;
            _view.SetProgress(0.0);
            _view.SetBusy(false, "Ready.");
        }

        if (refreshAfter)
        {
            await OnRefreshClickedAsync().ConfigureAwait(true);
        }
    }
}
