using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;
using UsbRepair.Core.Safety;
using UsbRepair.Core.Validation;

namespace UsbRepair.Core.Services;

public sealed record UnhidePreparation(
    MalwareScanResult? MalwareScan,
    UnhidePlan Plan);

/// <summary>
/// Central domain orchestrator for USB diagnostics, imaging, malware pre-scan,
/// scoped unhide, Storage-API repair (with chkdsk fallback), volume formatting, and disk wiping.
/// Re-verifies hardware/volume identity via <see cref="SafetyGuard"/> immediately before every destructive step
/// and records every destructive or blocked action in <see cref="IAuditLogger"/>.
/// </summary>
public sealed class RepairService
{
    private readonly IDriveProvider _driveProvider;
    private readonly IStorageOperations _storageOperations;
    private readonly IProcessRunner _processRunner;
    private readonly IMalwareScanner _malwareScanner;
    private readonly IUnhideService _unhideService;
    private readonly IDiskImager _diskImager;
    private readonly IDeviceEjector _deviceEjector;
    private readonly IUsbAntivirusScanner _antivirusScanner;
    private readonly SafetyGuard _safetyGuard;
    private readonly IAuditLogger _auditLogger;
    private readonly TimeProvider _timeProvider;

    public RepairService(
        IDriveProvider driveProvider,
        IStorageOperations storageOperations,
        IProcessRunner processRunner,
        IMalwareScanner malwareScanner,
        IUnhideService unhideService,
        IDiskImager diskImager,
        SafetyGuard safetyGuard,
        IAuditLogger auditLogger,
        TimeProvider? timeProvider = null,
        IDeviceEjector? deviceEjector = null,
        IUsbAntivirusScanner? antivirusScanner = null)
    {
        ArgumentNullException.ThrowIfNull(driveProvider);
        ArgumentNullException.ThrowIfNull(storageOperations);
        ArgumentNullException.ThrowIfNull(processRunner);
        ArgumentNullException.ThrowIfNull(malwareScanner);
        ArgumentNullException.ThrowIfNull(unhideService);
        ArgumentNullException.ThrowIfNull(diskImager);
        ArgumentNullException.ThrowIfNull(safetyGuard);
        ArgumentNullException.ThrowIfNull(auditLogger);

        _driveProvider = driveProvider;
        _storageOperations = storageOperations;
        _processRunner = processRunner;
        _malwareScanner = malwareScanner;
        _unhideService = unhideService;
        _diskImager = diskImager;
        _deviceEjector = deviceEjector ?? new Win32DeviceEjector();
        _antivirusScanner = antivirusScanner ?? new UsbAntivirusScanner();
        _safetyGuard = safetyGuard;
        _auditLogger = auditLogger;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public string AuditLogPath => _auditLogger.LogFilePath;

    public string QuarantineRootDirectory => _antivirusScanner.QuarantineRootDirectory;

    /// <summary>
    /// Lists all attached drives that pass <see cref="SafetyGuard.EvaluateEligibility"/>.
    /// (First safety check: at enumeration time.)
    /// </summary>
    public async Task<IReadOnlyList<UsbVolumeInfo>> ListSafeUsbVolumesAsync(CancellationToken ct = default)
    {
        var all = await _driveProvider.EnumerateAllDiskVolumesAsync(ct).ConfigureAwait(false);
        return all.Where(v => _safetyGuard.EvaluateEligibility(v, requireWritable: false).IsSafe).ToList();
    }

    /// <summary>
    /// Scans and optionally repairs a USB volume using Windows Storage CIM APIs first
    /// (<c>Repair-Volume -Scan</c> -> <c>-SpotFix</c> / <c>-OfflineScanAndFix</c>),
    /// falling back to <c>chkdsk.exe</c> with strict exit-code interpretation (0/1/2/3).
    /// </summary>
    public async Task<OperationResult<RepairOutcome>> RepairVolumeAsync(
        DriveIdentity target,
        RepairMode mode,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(output);

        var requireWritable = mode != RepairMode.ScanOnly;
        var (live, safety) = await ReverifyTargetAsync(
            actionName: $"Repair({mode})",
            expected: target,
            requireWritable: requireWritable,
            requireVolumeGuid: false,
            requireDriveLetter: mode == RepairMode.DeepBadSectorRecovery,
            blockIfBitLockerLocked: true,
            ct).ConfigureAwait(false);

        if (!safety.IsSafe || live is null)
        {
            output.Report($"[SafetyGuard] Blocked repair: {safety.Summary}");
            return OperationResult.Fail<RepairOutcome>($"Blocked by SafetyGuard: {safety.Summary}");
        }

        output.Report($"[Repair] Verified target: {live.FormatSummary()}");

        try
        {
            RepairOutcome outcome;
            string commandSummary;

            if (mode == RepairMode.DeepBadSectorRecovery)
            {
                if (live.DriveLetter is null)
                {
                    return OperationResult.Fail<RepairOutcome>(
                        "Deep bad-sector recovery (chkdsk /r /x) requires an assigned drive letter.");
                }

                output.Report("[Data Safety] WARNING: Deep bad-sector recovery (chkdsk /r /x) writes to the disk. If the USB drive has I/O errors, create a raw sector image first.");
                var selector = InputValidator.ValidateDriveLetter(live.DriveLetter);
                commandSummary = $"chkdsk.exe {selector} /r /x";
                outcome = await RunChkdskAsync(selector, ["/r", "/x"], output, ct).ConfigureAwait(false);
            }
            else if (InputValidator.IsValidVolumeGuid(live.VolumeGuid))
            {
                (outcome, commandSummary) = await RunStorageApiRepairWithFallbackAsync(live, mode, output, ct)
                    .ConfigureAwait(false);
            }
            else if (live.DriveLetter is not null)
            {
                var selector = InputValidator.ValidateDriveLetter(live.DriveLetter);
                IReadOnlyList<string> flags = mode == RepairMode.ScanOnly ? [] : ["/f", "/x"];
                commandSummary = flags.Count == 0
                    ? $"chkdsk.exe {selector}"
                    : $"chkdsk.exe {selector} {string.Join(' ', flags)}";
                outcome = await RunChkdskAsync(selector, flags, output, ct).ConfigureAwait(false);
            }
            else
            {
                return OperationResult.Fail<RepairOutcome>(
                    "Target has neither a mounted Volume GUID nor a drive letter. Consider imaging or wiping/reinitializing the disk.");
            }

            if (outcome.SuggestImagingFirst)
            {
                output.Report("[Data Safety] Recommendation: Create a sector-by-sector disk image before attempting further destructive repairs.");
            }

            await WriteAuditAsync(
                action: $"Repair:{mode}",
                volume: live,
                commandSummary: commandSummary,
                outcome: outcome.Succeeded ? "Succeeded" : "Failed",
                details: outcome.Summary).ConfigureAwait(false);

            return outcome.Succeeded
                ? OperationResult.Ok(outcome, outcome.Summary)
                : OperationResult.Fail<RepairOutcome>(outcome.Summary, outcome);
        }
        catch (OperationCanceledException)
        {
            await WriteAuditAsync($"Repair:{mode}", live, $"Repair({mode})", "Cancelled", "Cancelled by user.")
                .ConfigureAwait(false);
            return OperationResult.WasCancelled<RepairOutcome>();
        }
    }

    /// <summary>
    /// Creates a sector-by-sector raw image of a USB drive before running write-heavy repairs.
    /// Allows read-only drives so failing/write-locked flash drives can still be rescued.
    /// </summary>
    public async Task<OperationResult<DiskImageResult>> CreateDiskImageAsync(
        DiskImageRequest request,
        IProgress<string> output,
        IProgress<double>? percentProgress,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(output);

        var (live, allVolumes, safety) = await ReverifyTargetWithSnapshotAsync(
            actionName: "CreateDiskImage",
            expected: request.Target,
            requireWritable: false,
            requireVolumeGuid: false,
            requireDriveLetter: false,
            blockIfBitLockerLocked: false,
            ct).ConfigureAwait(false);

        if (!safety.IsSafe || live is null)
        {
            output.Report($"[SafetyGuard] Blocked imaging: {safety.Summary}");
            return OperationResult.Fail<DiskImageResult>($"Blocked by SafetyGuard: {safety.Summary}");
        }

        var siblingVolumes = allVolumes
            .Where(v => v.DiskNumber == live.DiskNumber &&
                        string.Equals(v.DiskUniqueId, live.DiskUniqueId, StringComparison.OrdinalIgnoreCase))
            .ToList();

        var blockedLetters = new HashSet<char>();
        var siblingGuids = new List<string>();
        foreach (var v in siblingVolumes)
        {
            if (v.DriveLetter is { } ch)
            {
                blockedLetters.Add(ch);
            }

            if (InputValidator.IsValidVolumeGuid(v.VolumeGuid))
            {
                siblingGuids.Add(v.VolumeGuid!);
            }
        }

        if (request.AdditionalBlockedDriveLetters is not null)
        {
            foreach (var ch in request.AdditionalBlockedDriveLetters)
            {
                blockedLetters.Add(ch);
            }
        }

        string validatedDest;
        try
        {
            validatedDest = InputValidator.ValidateImageDestinationPath(
                request.DestinationImagePath,
                live.DriveLetter,
                blockedLetters);
        }
        catch (ArgumentException ex)
        {
            return OperationResult.Fail<DiskImageResult>(ex.Message);
        }

        output.Report($"[Imaging] Verified source: {live.FormatSummary()}");

        try
        {
            var result = await _diskImager
                .CreateImageAsync(
                    live,
                    request with
                    {
                        DestinationImagePath = validatedDest,
                        AdditionalBlockedDriveLetters = blockedLetters,
                        AdditionalVolumeGuidsToLock = siblingGuids,
                    },
                    output,
                    percentProgress,
                    ct)
                .ConfigureAwait(false);

            var outcomeLabel = !result.Succeeded
                ? "Incomplete"
                : result.CompletedWithBadSectors
                    ? "CompletedWithBadSectors"
                    : "Succeeded";

            await WriteAuditAsync(
                action: "CreateDiskImage",
                volume: live,
                commandSummary: $"RawImage {(request.ImageWholeDisk ? live.ToIdentity().PhysicalDrivePath : live.VolumeGuid)} -> {result.ImagePath}",
                outcome: outcomeLabel,
                details: result.Summary).ConfigureAwait(false);

            return result.Succeeded
                ? OperationResult.Ok(result, result.Summary)
                : OperationResult.Fail<DiskImageResult>(result.Summary, result);
        }
        catch (OperationCanceledException)
        {
            await WriteAuditAsync("CreateDiskImage", live, $"RawImage -> {validatedDest}", "Cancelled", "Cancelled by user.")
                .ConfigureAwait(false);
            return OperationResult.WasCancelled<DiskImageResult>();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            output.Report($"[Imaging] Failed: {ex.Message}");
            await WriteAuditAsync("CreateDiskImage", live, $"RawImage -> {validatedDest}", "Failed", ex.Message)
                .ConfigureAwait(false);
            return OperationResult.Fail<DiskImageResult>($"Imaging failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Runs a standalone Windows Defender custom scan on the verified USB volume.
    /// </summary>
    public async Task<OperationResult<MalwareScanResult>> ScanMalwareAsync(
        DriveIdentity target,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(output);

        var (live, safety) = await ReverifyTargetAsync(
            actionName: "MalwareScan",
            expected: target,
            requireWritable: false,
            requireVolumeGuid: false,
            requireDriveLetter: true,
            blockIfBitLockerLocked: true,
            ct).ConfigureAwait(false);

        if (!safety.IsSafe || live is null)
        {
            output.Report($"[SafetyGuard] Blocked malware scan: {safety.Summary}");
            return OperationResult.Fail<MalwareScanResult>($"Blocked by SafetyGuard: {safety.Summary}");
        }

        try
        {
            var scanResult = await _malwareScanner.ScanVolumeAsync(live, output, ct).ConfigureAwait(false);
            var root = InputValidator.ValidateDriveRoot(live.DriveLetter);

            await WriteAuditAsync(
                action: "MalwareScan",
                volume: live,
                commandSummary: $"MpCmdRun.exe -Scan -ScanType 3 -File {root}",
                outcome: scanResult.Status.ToString(),
                details: scanResult.Summary).ConfigureAwait(false);

            return scanResult.Status is MalwareScanStatus.Clean or MalwareScanStatus.ThreatsDetectedAndRemediated
                ? OperationResult.Ok(scanResult, scanResult.Summary)
                : OperationResult.Fail<MalwareScanResult>(scanResult.Summary, scanResult);
        }
        catch (OperationCanceledException)
        {
            await WriteAuditAsync("MalwareScan", live, "MpCmdRun.exe", "Cancelled", "Cancelled by user.")
                .ConfigureAwait(false);
            return OperationResult.WasCancelled<MalwareScanResult>();
        }
    }

    /// <summary>
    /// Runs the built-in standalone USB antivirus scanner on the verified USB volume,
    /// optionally cross-checking with Windows Defender (<c>MpCmdRun.exe</c>).
    /// </summary>
    public async Task<OperationResult<AntivirusScanReport>> RunAntivirusScanAsync(
        DriveIdentity target,
        AntivirusScanMode mode,
        bool includeDefenderScan,
        IProgress<AntivirusScanProgress>? progress,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(output);

        var (live, safety) = await ReverifyTargetAsync(
            actionName: "AntivirusScan",
            expected: target,
            requireWritable: false,
            requireVolumeGuid: false,
            requireDriveLetter: true,
            blockIfBitLockerLocked: true,
            ct).ConfigureAwait(false);

        if (!safety.IsSafe || live is null)
        {
            output.Report($"[SafetyGuard] Blocked antivirus scan: {safety.Summary}");
            return OperationResult.Fail<AntivirusScanReport>($"Blocked by SafetyGuard: {safety.Summary}");
        }

        try
        {
            var report = await _antivirusScanner
                .ScanVolumeAsync(live, mode, progress, output, ct)
                .ConfigureAwait(false);

            MalwareScanResult? defenderResult = null;
            if (includeDefenderScan)
            {
                defenderResult = await _malwareScanner
                    .ScanVolumeAsync(live, output, ct)
                    .ConfigureAwait(false);

                var verdict = report.Verdict;
                var summary = report.Summary;
                if (defenderResult.Status is MalwareScanStatus.ThreatsDetected or MalwareScanStatus.ThreatsDetectedAndRemediated)
                {
                    verdict = AntivirusVerdict.ThreatsDetected;
                    summary = $"{summary} | Windows Defender: {defenderResult.Summary}";
                }
                else
                {
                    summary = $"{summary} | Windows Defender: {defenderResult.Status}";
                }

                report = report with
                {
                    Verdict = verdict,
                    DefenderResult = defenderResult,
                    Summary = summary,
                };
            }

            var root = InputValidator.ValidateDriveRoot(live.DriveLetter);
            await WriteAuditAsync(
                action: "AntivirusScan",
                volume: live,
                commandSummary: $"BuiltInAntivirus({mode}, Defender={includeDefenderScan}) {root}",
                outcome: report.Verdict.ToString(),
                details: report.Summary).ConfigureAwait(false);

            return OperationResult.Ok(report, report.Summary);
        }
        catch (OperationCanceledException)
        {
            await WriteAuditAsync("AntivirusScan", live, $"BuiltInAntivirus({mode})", "Cancelled", "Cancelled by user.")
                .ConfigureAwait(false);
            return OperationResult.WasCancelled<AntivirusScanReport>();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DirectoryNotFoundException)
        {
            output.Report($"[Antivirus] Scan failed: {ex.Message}");
            await WriteAuditAsync("AntivirusScan", live, $"BuiltInAntivirus({mode})", "Failed", ex.Message)
                .ConfigureAwait(false);
            return OperationResult.Fail<AntivirusScanReport>($"Antivirus scan failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Moves selected antivirus findings from the verified USB volume into isolated quarantine
    /// with a <c>.quarantined</c> extension and manifest JSON, logging the action to <c>audit.jsonl</c>.
    /// </summary>
    public async Task<OperationResult<AntivirusRemediationResult>> QuarantineThreatsAsync(
        DriveIdentity target,
        IReadOnlyList<AntivirusThreatFinding> findings,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(findings);
        ArgumentNullException.ThrowIfNull(output);

        var (live, safety) = await ReverifyTargetAsync(
            actionName: "AntivirusQuarantine",
            expected: target,
            requireWritable: true,
            requireVolumeGuid: false,
            requireDriveLetter: true,
            blockIfBitLockerLocked: true,
            ct).ConfigureAwait(false);

        if (!safety.IsSafe || live is null)
        {
            output.Report($"[SafetyGuard] Blocked threat quarantine: {safety.Summary}");
            return OperationResult.Fail<AntivirusRemediationResult>($"Blocked by SafetyGuard: {safety.Summary}");
        }

        try
        {
            var result = await _antivirusScanner
                .QuarantineFindingsAsync(live, findings, output, ct)
                .ConfigureAwait(false);

            await WriteAuditAsync(
                action: "AntivirusQuarantine",
                volume: live,
                commandSummary: $"Quarantine {findings.Count} threat item(s) -> {result.QuarantineDirectory ?? "(none)"}",
                outcome: result.FailedCount == 0 ? "Succeeded" : "CompletedWithErrors",
                details: result.Summary).ConfigureAwait(false);

            return result.FailedCount == 0
                ? OperationResult.Ok(result, result.Summary)
                : OperationResult.Fail(result.Summary, result);
        }
        catch (OperationCanceledException)
        {
            await WriteAuditAsync("AntivirusQuarantine", live, $"Quarantine {findings.Count} item(s)", "Cancelled", "Cancelled by user.")
                .ConfigureAwait(false);
            return OperationResult.WasCancelled<AntivirusRemediationResult>();
        }
    }

    /// <summary>
    /// Permanently deletes selected antivirus findings from the verified USB volume,
    /// enforcing root-boundary, protected-folder, and reparse-point safety checks.
    /// </summary>
    public async Task<OperationResult<AntivirusRemediationResult>> DeleteThreatsAsync(
        DriveIdentity target,
        IReadOnlyList<AntivirusThreatFinding> findings,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(findings);
        ArgumentNullException.ThrowIfNull(output);

        var (live, safety) = await ReverifyTargetAsync(
            actionName: "AntivirusDelete",
            expected: target,
            requireWritable: true,
            requireVolumeGuid: false,
            requireDriveLetter: true,
            blockIfBitLockerLocked: true,
            ct).ConfigureAwait(false);

        if (!safety.IsSafe || live is null)
        {
            output.Report($"[SafetyGuard] Blocked threat deletion: {safety.Summary}");
            return OperationResult.Fail<AntivirusRemediationResult>($"Blocked by SafetyGuard: {safety.Summary}");
        }

        try
        {
            var result = await _antivirusScanner
                .DeleteFindingsAsync(live, findings, output, ct)
                .ConfigureAwait(false);

            await WriteAuditAsync(
                action: "AntivirusDelete",
                volume: live,
                commandSummary: $"Delete {findings.Count} threat item(s)",
                outcome: result.FailedCount == 0 ? "Succeeded" : "CompletedWithErrors",
                details: result.Summary).ConfigureAwait(false);

            return result.FailedCount == 0
                ? OperationResult.Ok(result, result.Summary)
                : OperationResult.Fail(result.Summary, result);
        }
        catch (OperationCanceledException)
        {
            await WriteAuditAsync("AntivirusDelete", live, $"Delete {findings.Count} item(s)", "Cancelled", "Cancelled by user.")
                .ConfigureAwait(false);
            return OperationResult.WasCancelled<AntivirusRemediationResult>();
        }
    }

    /// <summary>
    /// Step 1 of safe unhiding: runs Defender malware scan first (by default) to remediate shortcut viruses,
    /// then scans for hidden/system user files to produce a preview plan without modifying any attributes yet.
    /// </summary>
    public async Task<OperationResult<UnhidePreparation>> PrepareUnhideAsync(
        DriveIdentity target,
        bool runMalwareScanFirst,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(output);

        var (live, safety) = await ReverifyTargetAsync(
            actionName: "PrepareUnhide",
            expected: target,
            requireWritable: true,
            requireVolumeGuid: false,
            requireDriveLetter: true,
            blockIfBitLockerLocked: true,
            ct).ConfigureAwait(false);

        if (!safety.IsSafe || live is null)
        {
            output.Report($"[SafetyGuard] Blocked unhide preparation: {safety.Summary}");
            return OperationResult.Fail<UnhidePreparation>($"Blocked by SafetyGuard: {safety.Summary}");
        }

        try
        {
            MalwareScanResult? malwareResult = null;
            if (runMalwareScanFirst)
            {
                malwareResult = await _malwareScanner.ScanVolumeAsync(live, output, ct).ConfigureAwait(false);
                var root = InputValidator.ValidateDriveRoot(live.DriveLetter);
                await WriteAuditAsync(
                    action: "PreUnhideMalwareScan",
                    volume: live,
                    commandSummary: $"MpCmdRun.exe -Scan -ScanType 3 -File {root}",
                    outcome: malwareResult.Status.ToString(),
                    details: malwareResult.Summary).ConfigureAwait(false);
            }

            var plan = await _unhideService.BuildPreviewAsync(live, output, ct).ConfigureAwait(false);
            var prep = new UnhidePreparation(malwareResult, plan);

            return OperationResult.Ok(
                prep,
                $"Found {plan.ItemsToUnhide.Count} hidden/system user item(s) to restore.");
        }
        catch (OperationCanceledException)
        {
            return OperationResult.WasCancelled<UnhidePreparation>();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            output.Report($"[Unhide] Preview failed: {ex.Message}");
            return OperationResult.Fail<UnhidePreparation>($"Unhide preview failed: {ex.Message}");
        }
    }

    /// <summary>
    /// Step 2 of safe unhiding: re-verifies hardware identity and applies the user-approved <see cref="UnhidePlan"/>.
    /// </summary>
    public Task<OperationResult<UnhideResult>> ApplyUnhideAsync(
        UnhidePlan plan,
        IProgress<string> output,
        CancellationToken ct) => ApplyUnhideAsync(plan, deleteFlaggedShortcuts: false, output, ct);

    /// <summary>
    /// Step 2 of safe unhiding: re-verifies hardware identity and applies the user-approved <see cref="UnhidePlan"/>.
    /// Optionally deletes confirmed shortcut-virus <c>.lnk</c> clones when <paramref name="deleteFlaggedShortcuts"/> is true.
    /// </summary>
    public async Task<OperationResult<UnhideResult>> ApplyUnhideAsync(
        UnhidePlan plan,
        bool deleteFlaggedShortcuts,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(output);

        var (live, safety) = await ReverifyTargetAsync(
            actionName: "ApplyUnhide",
            expected: plan.Target,
            requireWritable: true,
            requireVolumeGuid: false,
            requireDriveLetter: true,
            blockIfBitLockerLocked: true,
            ct).ConfigureAwait(false);

        if (!safety.IsSafe || live is null)
        {
            output.Report($"[SafetyGuard] Blocked unhide apply: {safety.Summary}");
            return OperationResult.Fail<UnhideResult>($"Blocked by SafetyGuard: {safety.Summary}");
        }

        var liveRoot = InputValidator.ValidateDriveRoot(live.DriveLetter);
        if (!string.Equals(
                Path.GetFullPath(liveRoot),
                Path.GetFullPath(plan.VolumeRoot),
                StringComparison.OrdinalIgnoreCase))
        {
            const string mismatch = "Target volume root changed between preview and apply. Re-run preview.";
            await WriteAuditAsync("ApplyUnhide", live, $"Unhide {plan.VolumeRoot}", "BlockedBySafetyGuard", mismatch)
                .ConfigureAwait(false);
            return OperationResult.Fail<UnhideResult>(mismatch);
        }

        try
        {
            var result = await _unhideService
                .ApplyUnhideAsync(plan, deleteFlaggedShortcuts, output, ct)
                .ConfigureAwait(false);

            await WriteAuditAsync(
                action: "ApplyUnhide",
                volume: live,
                commandSummary: $"ScopedUnhide {liveRoot} ({plan.ItemsToUnhide.Count} planned, DeleteShortcuts={deleteFlaggedShortcuts})",
                outcome: result.FailedCount == 0 ? "Succeeded" : "CompletedWithErrors",
                details: $"Modified={result.ModifiedCount}, DeletedShortcuts={result.DeletedShortcutsCount}, Skipped={result.SkippedCount}, Failed={result.FailedCount}")
                .ConfigureAwait(false);

            return OperationResult.Ok(
                result,
                $"Unhide finished: {result.ModifiedCount} item(s) restored, {result.DeletedShortcutsCount} shortcut clone(s) deleted, {result.SkippedCount} skipped, {result.FailedCount} failed.");
        }
        catch (OperationCanceledException)
        {
            await WriteAuditAsync("ApplyUnhide", live, $"ScopedUnhide {liveRoot}", "Cancelled", "Cancelled by user.")
                .ConfigureAwait(false);
            return OperationResult.WasCancelled<UnhideResult>();
        }
    }

    /// <summary>
    /// Clears the software Read-Only attribute on a verified USB disk via <c>MSFT_Disk.SetAttributes(IsReadOnly: false)</c>
    /// and verifies whether hardware/firmware still forces read-only mode.
    /// </summary>
    public async Task<OperationResult<StorageOperationResult>> ClearReadOnlyAttributeAsync(
        DriveIdentity target,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(output);

        var (live, safety) = await ReverifyTargetAsync(
            actionName: "ClearReadOnly",
            expected: target,
            requireWritable: false,
            requireVolumeGuid: false,
            requireDriveLetter: false,
            blockIfBitLockerLocked: false,
            ct).ConfigureAwait(false);

        if (!safety.IsSafe || live is null)
        {
            output.Report($"[SafetyGuard] Blocked Clear Read-Only: {safety.Summary}");
            return OperationResult.Fail<StorageOperationResult>($"Blocked by SafetyGuard: {safety.Summary}");
        }

        var cmdSummary = $"MSFT_Disk.SetAttributes Disk={live.DiskNumber} IsReadOnly=false";
        try
        {
            var result = await _storageOperations.ClearDiskReadOnlyAsync(live, output, ct).ConfigureAwait(false);

            await WriteAuditAsync(
                action: "ClearReadOnly",
                volume: live,
                commandSummary: cmdSummary,
                outcome: result.Succeeded ? "Succeeded" : "Failed",
                details: result.Message).ConfigureAwait(false);

            return result.Succeeded
                ? OperationResult.Ok(result, result.Message)
                : OperationResult.Fail(result.Message, result);
        }
        catch (OperationCanceledException)
        {
            await WriteAuditAsync("ClearReadOnly", live, cmdSummary, "Cancelled", "Cancelled by user.")
                .ConfigureAwait(false);
            return OperationResult.WasCancelled<StorageOperationResult>();
        }
    }

    /// <summary>
    /// Safely locks, dismounts, and ejects a verified USB drive so it can be unplugged cleanly.
    /// </summary>
    public async Task<OperationResult> SafeEjectAsync(
        DriveIdentity target,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(output);

        var (live, allVolumes, safety) = await ReverifyTargetWithSnapshotAsync(
            actionName: "SafeEject",
            expected: target,
            requireWritable: false,
            requireVolumeGuid: false,
            requireDriveLetter: false,
            blockIfBitLockerLocked: false,
            ct).ConfigureAwait(false);

        if (!safety.IsSafe || live is null)
        {
            output.Report($"[SafetyGuard] Blocked Safe Eject: {safety.Summary}");
            return OperationResult.Fail($"Blocked by SafetyGuard: {safety.Summary}");
        }

        var siblingVolumes = allVolumes
            .Where(v => v.DiskNumber == live.DiskNumber &&
                        string.Equals(v.DiskUniqueId, live.DiskUniqueId, StringComparison.OrdinalIgnoreCase))
            .ToList();

        var cmdSummary = $"SafeEject Disk={live.DiskNumber} ({live.DriveSelector ?? live.VolumeGuid})";
        try
        {
            var result = await _deviceEjector
                .SafeEjectDiskAsync(live, siblingVolumes, output, ct)
                .ConfigureAwait(false);

            await WriteAuditAsync(
                action: "SafeEject",
                volume: live,
                commandSummary: cmdSummary,
                outcome: result.Succeeded ? "Succeeded" : "Failed",
                details: result.Message).ConfigureAwait(false);

            return result;
        }
        catch (OperationCanceledException)
        {
            await WriteAuditAsync("SafeEject", live, cmdSummary, "Cancelled", "Cancelled by user.")
                .ConfigureAwait(false);
            return OperationResult.WasCancelled();
        }
    }

    /// <summary>
    /// Formats a USB volume via Windows Storage API (<c>MSFT_Volume.Format</c>),
    /// enforcing live identity re-verification, typed confirmation, FAT32 32 GB steering, and audit logging.
    /// </summary>
    public async Task<OperationResult<StorageOperationResult>> FormatVolumeAsync(
        FormatRequest request,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(output);

        var (live, safety) = await ReverifyTargetAsync(
            actionName: "FormatVolume",
            expected: request.Target,
            requireWritable: true,
            requireVolumeGuid: true,
            requireDriveLetter: false,
            blockIfBitLockerLocked: false,
            ct).ConfigureAwait(false);

        if (!safety.IsSafe || live is null)
        {
            output.Report($"[SafetyGuard] Blocked format: {safety.Summary}");
            return OperationResult.Fail<StorageOperationResult>($"Blocked by SafetyGuard: {safety.Summary}");
        }

        var confirmCheck = SafetyGuard.ValidateFormatConfirmation(live, request.ConfirmationToken);
        if (!confirmCheck.IsSafe)
        {
            output.Report($"[SafetyGuard] {confirmCheck.Summary}");
            await WriteAuditAsync("FormatVolume", live, "MSFT_Volume.Format", "RejectedConfirmation", confirmCheck.Summary)
                .ConfigureAwait(false);
            return OperationResult.Fail<StorageOperationResult>(confirmCheck.Summary);
        }

        var fsSizeCheck = SafetyGuard.ValidateFileSystemForSize(
            live,
            request.FileSystem,
            request.AllowFat32Over32GbOverride);
        if (!fsSizeCheck.IsSafe)
        {
            output.Report($"[SafetyGuard] {fsSizeCheck.Summary}");
            await WriteAuditAsync("FormatVolume", live, $"MSFT_Volume.Format {request.FileSystem}", "BlockedBySizePolicy", fsSizeCheck.Summary)
                .ConfigureAwait(false);
            return OperationResult.Fail<StorageOperationResult>(fsSizeCheck.Summary);
        }

        string validatedLabel;
        try
        {
            validatedLabel = InputValidator.ValidateVolumeLabel(request.VolumeLabel, request.FileSystem);
        }
        catch (ArgumentException ex)
        {
            return OperationResult.Fail<StorageOperationResult>(ex.Message);
        }

        var cmdSummary = $"MSFT_Volume.Format VolumeGuid={live.VolumeGuid} FileSystem={request.FileSystem.ToStorageName()} Quick={request.QuickFormat} Label='{validatedLabel}'";
        output.Report($"[Format] Verified target: {live.FormatSummary()}");

        try
        {
            var result = await _storageOperations
                .FormatVolumeAsync(live, request.FileSystem, validatedLabel, request.QuickFormat, output, ct, request.AllocationUnitSizeBytes)
                .ConfigureAwait(false);

            await WriteAuditAsync(
                action: "FormatVolume",
                volume: live,
                commandSummary: cmdSummary,
                outcome: result.Succeeded ? "Succeeded" : "Failed",
                details: result.Message).ConfigureAwait(false);

            return result.Succeeded
                ? OperationResult.Ok(result, result.Message)
                : OperationResult.Fail<StorageOperationResult>(result.Message, result);
        }
        catch (OperationCanceledException)
        {
            await WriteAuditAsync("FormatVolume", live, cmdSummary, "Cancelled", "Cancelled by user.")
                .ConfigureAwait(false);
            return OperationResult.WasCancelled<StorageOperationResult>();
        }
    }

    /// <summary>
    /// Clears all partitions/data on a USB disk via <c>MSFT_Disk.Clear</c>, initializes MBR/GPT,
    /// creates a maximum-size partition, and formats it via <c>MSFT_Volume.Format</c>.
    /// </summary>
    public async Task<OperationResult<StorageOperationResult>> WipeAndFormatDiskAsync(
        WipeDiskRequest request,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(output);

        var (live, safety) = await ReverifyTargetAsync(
            actionName: "WipeDisk",
            expected: request.Target,
            requireWritable: true,
            requireVolumeGuid: false,
            requireDriveLetter: false,
            blockIfBitLockerLocked: false,
            ct).ConfigureAwait(false);

        if (!safety.IsSafe || live is null)
        {
            output.Report($"[SafetyGuard] Blocked disk wipe: {safety.Summary}");
            return OperationResult.Fail<StorageOperationResult>($"Blocked by SafetyGuard: {safety.Summary}");
        }

        var confirmCheck = SafetyGuard.ValidateWipeConfirmation(live, request.ConfirmationToken);
        if (!confirmCheck.IsSafe)
        {
            output.Report($"[SafetyGuard] {confirmCheck.Summary}");
            await WriteAuditAsync("WipeDisk", live, "MSFT_Disk.Clear", "RejectedConfirmation", confirmCheck.Summary)
                .ConfigureAwait(false);
            return OperationResult.Fail<StorageOperationResult>(confirmCheck.Summary);
        }

        var fsSizeCheck = SafetyGuard.ValidateFileSystemForSize(live, request.FileSystem, request.AllowFat32Over32GbOverride);
        if (!fsSizeCheck.IsSafe)
        {
            output.Report($"[SafetyGuard] {fsSizeCheck.Summary}");
            await WriteAuditAsync("WipeDisk", live, $"MSFT_Disk.Clear -> {request.FileSystem}", "BlockedBySizePolicy", fsSizeCheck.Summary)
                .ConfigureAwait(false);
            return OperationResult.Fail<StorageOperationResult>(fsSizeCheck.Summary);
        }

        string validatedLabel;
        try
        {
            validatedLabel = InputValidator.ValidateVolumeLabel(request.VolumeLabel, request.FileSystem);
        }
        catch (ArgumentException ex)
        {
            return OperationResult.Fail<StorageOperationResult>(ex.Message);
        }

        var style = request.UseGpt ? "GPT" : "MBR";
        var cmdSummary = $"MSFT_Disk.Clear Disk={live.DiskNumber} -> Initialize({style}) -> CreatePartition -> Format({request.FileSystem.ToStorageName()}, Label='{validatedLabel}')";
        output.Report($"[Wipe] Verified target: {live.FormatSummary()}");

        try
        {
            var result = await _storageOperations
                .ClearInitializeAndFormatDiskAsync(live, request.FileSystem, validatedLabel, request.UseGpt, output, ct, request.AllocationUnitSizeBytes)
                .ConfigureAwait(false);

            await WriteAuditAsync(
                action: "WipeDisk",
                volume: live,
                commandSummary: cmdSummary,
                outcome: result.Succeeded ? "Succeeded" : "Failed",
                details: result.Message).ConfigureAwait(false);

            return result.Succeeded
                ? OperationResult.Ok(result, result.Message)
                : OperationResult.Fail<StorageOperationResult>(result.Message, result);
        }
        catch (OperationCanceledException)
        {
            await WriteAuditAsync("WipeDisk", live, cmdSummary, "Cancelled", "Cancelled by user.")
                .ConfigureAwait(false);
            return OperationResult.WasCancelled<StorageOperationResult>();
        }
    }

    private async Task<(RepairOutcome Outcome, string CommandSummary)> RunStorageApiRepairWithFallbackAsync(
        UsbVolumeInfo live,
        RepairMode mode,
        IProgress<string> output,
        CancellationToken ct)
    {
        if (mode == RepairMode.ScanOnly)
        {
            var scanRes = await _storageOperations
                .RepairVolumeAsync(live, StorageRepairAction.Scan, output, ct)
                .ConfigureAwait(false);

            if (!scanRes.IsUnsupported && scanRes.ReturnValue == 0 &&
                scanRes.RepairStatus is not (VolumeRepairStatus.Unknown or VolumeRepairStatus.ScanNotSupported))
            {
                return (InterpretStorageRepair(scanRes), $"MSFT_Volume.Repair(Scan) {live.VolumeGuid}");
            }

            if (live.DriveLetter is not null)
            {
                output.Report("[Repair] Storage API online scan is not supported on this file system; falling back to read-only chkdsk.");
                var selector = InputValidator.ValidateDriveLetter(live.DriveLetter);
                var chkdsk = await RunChkdskAsync(selector, [], output, ct).ConfigureAwait(false);
                return (chkdsk, $"chkdsk.exe {selector}");
            }

            return (InterpretStorageRepair(scanRes), $"MSFT_Volume.Repair(Scan) {live.VolumeGuid}");
        }

        if (mode == RepairMode.OfflineScanAndFix)
        {
            var offlineRes = await _storageOperations
                .RepairVolumeAsync(live, StorageRepairAction.OfflineScanAndFix, output, ct)
                .ConfigureAwait(false);

            if (!offlineRes.IsUnsupported && offlineRes.ReturnValue == 0 &&
                offlineRes.RepairStatus is not (VolumeRepairStatus.Unknown or VolumeRepairStatus.ScanNotSupported))
            {
                return (InterpretStorageRepair(offlineRes), $"MSFT_Volume.Repair(OfflineScanAndFix) {live.VolumeGuid}");
            }

            if (live.DriveLetter is not null)
            {
                output.Report("[Repair] Storage API offline repair unavailable; falling back to chkdsk /f /x.");
                var selector = InputValidator.ValidateDriveLetter(live.DriveLetter);
                var chkdsk = await RunChkdskAsync(selector, ["/f", "/x"], output, ct).ConfigureAwait(false);
                return (chkdsk, $"chkdsk.exe {selector} /f /x");
            }

            return (InterpretStorageRepair(offlineRes), $"MSFT_Volume.Repair(OfflineScanAndFix) {live.VolumeGuid}");
        }

        // Smart ScanAndFix flow: Scan -> SpotFix or OfflineScanAndFix -> chkdsk /f /x fallback
        var initialScan = await _storageOperations
            .RepairVolumeAsync(live, StorageRepairAction.Scan, output, ct)
            .ConfigureAwait(false);

        if (!initialScan.IsUnsupported && initialScan.ReturnValue == 0)
        {
            switch (initialScan.RepairStatus)
            {
                case VolumeRepairStatus.NoErrorsFound:
                case VolumeRepairStatus.ScanNoErrorsFound:
                case VolumeRepairStatus.ErrorsFixed:
                case VolumeRepairStatus.ScanErrorsFoundAndFixedOnline:
                case VolumeRepairStatus.ScanFoundAndFixedLeaks:
                    return (InterpretStorageRepair(initialScan), $"MSFT_Volume.Repair(Scan) {live.VolumeGuid}");

                case VolumeRepairStatus.ScanErrorsFoundNeedSpotFix:
                case VolumeRepairStatus.ScanErrorsFixedOnlineAlsoNeedSpotFix:
                    output.Report("[Repair] Online scan requested SpotFix; invoking MSFT_Volume.Repair(SpotFix)...");
                    var spotRes = await _storageOperations
                        .RepairVolumeAsync(live, StorageRepairAction.SpotFix, output, ct)
                        .ConfigureAwait(false);
                    if (!spotRes.IsUnsupported && spotRes.ReturnValue == 0 && spotRes.RepairStatus == VolumeRepairStatus.NeedOfflineScanAndFix)
                    {
                        output.Report("[Repair] SpotFix requested OfflineScanAndFix; escalating...");
                        break;
                    }

                    return (InterpretStorageRepair(spotRes), $"MSFT_Volume.Repair(Scan -> SpotFix) {live.VolumeGuid}");

                case VolumeRepairStatus.NeedOfflineScanAndFix:
                case VolumeRepairStatus.ScanFoundLeaks:
                case VolumeRepairStatus.MinorErrorsFixedOrCleanup:
                case VolumeRepairStatus.Failed:
                    output.Report("[Repair] Escalating to MSFT_Volume.Repair(OfflineScanAndFix)...");
                    break;
            }
        }
        else if (initialScan.IsUnsupported)
        {
            output.Report("[Repair] Online scan unsupported (typical for FAT32/exFAT); proceeding to OfflineScanAndFix...");
        }

        var escalatedOffline = await _storageOperations
            .RepairVolumeAsync(live, StorageRepairAction.OfflineScanAndFix, output, ct)
            .ConfigureAwait(false);

        if (!escalatedOffline.IsUnsupported && escalatedOffline.ReturnValue == 0 &&
            escalatedOffline.RepairStatus is not (VolumeRepairStatus.Unknown or VolumeRepairStatus.ScanNotSupported))
        {
            return (InterpretStorageRepair(escalatedOffline), $"MSFT_Volume.Repair(OfflineScanAndFix) {live.VolumeGuid}");
        }

        if (live.DriveLetter is not null)
        {
            output.Report("[Repair] Falling back to chkdsk /f /x...");
            var selector = InputValidator.ValidateDriveLetter(live.DriveLetter);
            var chkdsk = await RunChkdskAsync(selector, ["/f", "/x"], output, ct).ConfigureAwait(false);
            return (chkdsk, $"chkdsk.exe {selector} /f /x");
        }

        return (InterpretStorageRepair(escalatedOffline), $"MSFT_Volume.Repair(OfflineScanAndFix) {live.VolumeGuid}");
    }

    private async Task<RepairOutcome> RunChkdskAsync(
        string validatedDriveSelector,
        IReadOnlyList<string> flags,
        IProgress<string> output,
        CancellationToken ct)
    {
        var args = new List<string>(1 + flags.Count) { validatedDriveSelector };
        args.AddRange(flags);

        var chkdskPath = Path.Combine(Environment.SystemDirectory, "chkdsk.exe");
        output.Report($"[chkdsk] Running: {chkdskPath} {string.Join(' ', args)}");
        var exitCode = await _processRunner.RunAsync(chkdskPath, args, output, ct).ConfigureAwait(false);

        return InterpretChkdskExitCode(exitCode);
    }

    public static RepairOutcome InterpretChkdskExitCode(int exitCode) => exitCode switch
    {
        0 => new RepairOutcome(
            Succeeded: true,
            UsedChkdskFallback: true,
            StorageStatus: null,
            ChkdskStatus: ChkdskOutcome.NoErrors,
            ExitCode: exitCode,
            Summary: "chkdsk completed (exit code 0): no errors found."),
        1 => new RepairOutcome(
            Succeeded: true,
            UsedChkdskFallback: true,
            StorageStatus: null,
            ChkdskStatus: ChkdskOutcome.ErrorsFixed,
            ExitCode: exitCode,
            Summary: "chkdsk completed (exit code 1): errors were found and fixed."),
        2 => new RepairOutcome(
            Succeeded: true,
            UsedChkdskFallback: true,
            StorageStatus: null,
            ChkdskStatus: ChkdskOutcome.CleanupNeededOrPerformed,
            ExitCode: exitCode,
            Summary: "chkdsk completed (exit code 2): disk cleanup was performed or is recommended."),
        3 => new RepairOutcome(
            Succeeded: false,
            UsedChkdskFallback: true,
            StorageStatus: null,
            ChkdskStatus: ChkdskOutcome.CouldNotCheckOrFix,
            ExitCode: exitCode,
            Summary: "chkdsk failed (exit code 3): could not check disk or errors could not be fixed.",
            SuggestImagingFirst: true),
        _ => new RepairOutcome(
            Succeeded: false,
            UsedChkdskFallback: true,
            StorageStatus: null,
            ChkdskStatus: ChkdskOutcome.Unknown,
            ExitCode: exitCode,
            Summary: $"chkdsk exited with unexpected code {exitCode}.",
            SuggestImagingFirst: true),
    };

    private static RepairOutcome InterpretStorageRepair(StorageRepairResult res)
    {
        if (res.ReturnValue != 0)
        {
            return new RepairOutcome(
                Succeeded: false,
                UsedChkdskFallback: false,
                StorageStatus: res.RepairStatus,
                ChkdskStatus: null,
                ExitCode: (int)res.ReturnValue,
                Summary: res.Message,
                SuggestImagingFirst: true);
        }

        var succeeded = res.RepairStatus is
            VolumeRepairStatus.NoErrorsFound or
            VolumeRepairStatus.ErrorsFixed or
            VolumeRepairStatus.MinorErrorsFixedOrCleanup or
            VolumeRepairStatus.ScanNoErrorsFound or
            VolumeRepairStatus.ScanErrorsFoundAndFixedOnline or
            VolumeRepairStatus.ScanFoundAndFixedLeaks or
            VolumeRepairStatus.TriageComplete or
            VolumeRepairStatus.SalvageDone;

        var suggestImaging = res.RepairStatus is
            VolumeRepairStatus.Failed or
            VolumeRepairStatus.ScanFatalSnapshotError or
            VolumeRepairStatus.TriageFailed;

        return new RepairOutcome(
            Succeeded: succeeded,
            UsedChkdskFallback: false,
            StorageStatus: res.RepairStatus,
            ChkdskStatus: null,
            ExitCode: (int)res.ReturnValue,
            Summary: res.Message,
            SuggestImagingFirst: suggestImaging);
    }

    private async Task<(UsbVolumeInfo? Live, SafetyCheckResult Safety)> ReverifyTargetAsync(
        string actionName,
        DriveIdentity expected,
        bool requireWritable,
        bool requireVolumeGuid,
        bool requireDriveLetter,
        bool blockIfBitLockerLocked,
        CancellationToken ct)
    {
        var live = await _driveProvider.FindByIdentityAsync(expected, ct).ConfigureAwait(false);
        var safety = _safetyGuard.VerifyBeforeDestructiveAction(
            expected,
            live,
            requireWritable: requireWritable,
            requireVolumeGuid: requireVolumeGuid,
            requireDriveLetter: requireDriveLetter,
            blockIfBitLockerLocked: blockIfBitLockerLocked);

        if (!safety.IsSafe)
        {
            await _auditLogger.RecordAsync(new AuditLogEntry(
                TimestampUtc: _timeProvider.GetUtcNow(),
                Action: actionName,
                DiskNumber: live?.DiskNumber ?? expected.DiskNumber,
                DiskUniqueId: live?.DiskUniqueId ?? expected.DiskUniqueId,
                DiskSerial: live?.EffectiveSerial ?? expected.SerialNumber,
                VolumeGuid: live?.VolumeGuid ?? expected.VolumeGuid,
                DriveLetter: live?.DriveSelector ?? expected.ObservedDriveSelector,
                CommandSummary: actionName,
                Outcome: "BlockedBySafetyGuard",
                Details: safety.Summary), CancellationToken.None).ConfigureAwait(false);
        }

        return (live, safety);
    }

    private async Task<(UsbVolumeInfo? Live, IReadOnlyList<UsbVolumeInfo> AllVolumes, SafetyCheckResult Safety)> ReverifyTargetWithSnapshotAsync(
        string actionName,
        DriveIdentity expected,
        bool requireWritable,
        bool requireVolumeGuid,
        bool requireDriveLetter,
        bool blockIfBitLockerLocked,
        CancellationToken ct)
    {
        var all = await _driveProvider.EnumerateAllDiskVolumesAsync(ct).ConfigureAwait(false);
        var live = MatchVolumeByIdentity(all, expected);

        var safety = _safetyGuard.VerifyBeforeDestructiveAction(
            expected,
            live,
            requireWritable: requireWritable,
            requireVolumeGuid: requireVolumeGuid,
            requireDriveLetter: requireDriveLetter,
            blockIfBitLockerLocked: blockIfBitLockerLocked);

        if (!safety.IsSafe)
        {
            await _auditLogger.RecordAsync(new AuditLogEntry(
                TimestampUtc: _timeProvider.GetUtcNow(),
                Action: actionName,
                DiskNumber: live?.DiskNumber ?? expected.DiskNumber,
                DiskUniqueId: live?.DiskUniqueId ?? expected.DiskUniqueId,
                DiskSerial: live?.EffectiveSerial ?? expected.SerialNumber,
                VolumeGuid: live?.VolumeGuid ?? expected.VolumeGuid,
                DriveLetter: live?.DriveSelector ?? expected.ObservedDriveSelector,
                CommandSummary: actionName,
                Outcome: "BlockedBySafetyGuard",
                Details: safety.Summary), CancellationToken.None).ConfigureAwait(false);
        }

        return (live, all, safety);
    }

    private static UsbVolumeInfo? MatchVolumeByIdentity(IReadOnlyList<UsbVolumeInfo> all, DriveIdentity identity)
    {
        if (!string.IsNullOrWhiteSpace(identity.VolumeGuid))
        {
            var byGuid = all.FirstOrDefault(v =>
                string.Equals(v.DiskUniqueId, identity.DiskUniqueId, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(v.VolumeGuid, identity.VolumeGuid, StringComparison.OrdinalIgnoreCase));
            if (byGuid is not null)
            {
                return byGuid;
            }
        }

        if (identity.PartitionNumber is not null)
        {
            var byPart = all.FirstOrDefault(v =>
                string.Equals(v.DiskUniqueId, identity.DiskUniqueId, StringComparison.OrdinalIgnoreCase) &&
                v.PartitionNumber == identity.PartitionNumber);
            if (byPart is not null)
            {
                return byPart;
            }
        }

        return all.FirstOrDefault(v =>
            string.Equals(v.DiskUniqueId, identity.DiskUniqueId, StringComparison.OrdinalIgnoreCase) &&
            v.DiskNumber == identity.DiskNumber);
    }

    private Task WriteAuditAsync(
        string action,
        UsbVolumeInfo volume,
        string commandSummary,
        string outcome,
        string? details)
    {
        var entry = new AuditLogEntry(
            TimestampUtc: _timeProvider.GetUtcNow(),
            Action: action,
            DiskNumber: volume.DiskNumber,
            DiskUniqueId: volume.DiskUniqueId,
            DiskSerial: volume.EffectiveSerial,
            VolumeGuid: volume.VolumeGuid,
            DriveLetter: volume.DriveSelector,
            CommandSummary: commandSummary,
            Outcome: outcome,
            Details: details);

        return _auditLogger.RecordAsync(entry, CancellationToken.None);
    }
}
