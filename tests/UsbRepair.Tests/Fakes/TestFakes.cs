using System.Collections.Concurrent;
using UsbRepair.App.Presenters;
using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;
using UsbRepair.Core.Services;

namespace UsbRepair.Tests.Fakes;

internal static class TestVolumes
{
    public const string UsbVolumeGuid = @"\\?\Volume{11111111-2222-3333-4444-555555555555}\";
    public const string UsbSsdVolumeGuid = @"\\?\Volume{66666666-7777-8888-9999-aaaaaaaaaaaa}\";
    public const string SystemVolumeGuid = @"\\?\Volume{cccccccc-dddd-eeee-ffff-000000000000}\";

    public static UsbVolumeInfo SafeUsbFlash(char? driveLetter = 'E', ulong sizeBytes = 16UL * 1024 * 1024 * 1024) => new()
    {
        DiskNumber = 2,
        DiskUniqueId = "USB-FLASH-UID-001",
        FriendlyName = "SanDisk Ultra USB 3.0",
        Model = "SanDisk Ultra",
        SerialNumber = "SN-USB-001",
        BusType = DiskBusType.Usb,
        DiskSizeBytes = sizeBytes,
        LogicalSectorSize = 512,
        PartitionNumber = 1,
        VolumeGuid = UsbVolumeGuid,
        DriveLetter = driveLetter,
        FileSystem = "FAT32",
        FileSystemLabel = "MY_USB",
        VolumeSizeBytes = sizeBytes,
        DiskHealthStatus = "Healthy",
        VolumeHealthStatus = "Healthy",
    };

    public static UsbVolumeInfo SafeUsbSsd(char? driveLetter = 'F', ulong sizeBytes = 512UL * 1024 * 1024 * 1024) => new()
    {
        DiskNumber = 3,
        DiskUniqueId = "USB-SSD-UID-002",
        FriendlyName = "Samsung Portable SSD T7",
        Model = "Samsung PSSD T7",
        SerialNumber = "SN-T7-999",
        BusType = DiskBusType.Usb,
        DiskSizeBytes = sizeBytes,
        LogicalSectorSize = 512,
        PartitionNumber = 1,
        VolumeGuid = UsbSsdVolumeGuid,
        DriveLetter = driveLetter,
        FileSystem = "exFAT",
        FileSystemLabel = "SSD_WORK",
        VolumeSizeBytes = sizeBytes,
        DiskHealthStatus = "Healthy",
        VolumeHealthStatus = "Healthy",
    };

    public static UsbVolumeInfo SystemNvmeDisk() => new()
    {
        DiskNumber = 0,
        DiskUniqueId = "NVME-SYS-000",
        FriendlyName = "WD Black SN850X",
        Model = "WD Black SN850X",
        SerialNumber = "SN-SYS-000",
        BusType = DiskBusType.Nvme,
        DiskSizeBytes = 1000UL * 1024 * 1024 * 1024,
        LogicalSectorSize = 512,
        IsBootDisk = true,
        IsSystemDisk = true,
        BootFromDisk = true,
        PartitionNumber = 3,
        IsBootPartition = true,
        VolumeGuid = SystemVolumeGuid,
        DriveLetter = 'C',
        FileSystem = "NTFS",
        FileSystemLabel = "Windows",
    };

    public static UsbVolumeInfo InternalSataDataDisk() => new()
    {
        DiskNumber = 1,
        DiskUniqueId = "SATA-DATA-001",
        FriendlyName = "Seagate Barracuda 2TB",
        Model = "ST2000DM008",
        SerialNumber = "SN-SATA-001",
        BusType = DiskBusType.Sata,
        DiskSizeBytes = 2000UL * 1024 * 1024 * 1024,
        PartitionNumber = 1,
        VolumeGuid = @"\\?\Volume{12121212-3434-5656-7878-909090909090}\",
        DriveLetter = 'D',
        FileSystem = "NTFS",
    };

    public static UsbVolumeInfo VirtualVhdxDisk(string uniqueId = "VHDX-TEST-UID-77") => new()
    {
        DiskNumber = 4,
        DiskUniqueId = uniqueId,
        FriendlyName = "Msft Virtual Disk",
        Model = "Virtual Disk",
        SerialNumber = "SN-VHDX-77",
        BusType = DiskBusType.FileBackedVirtual,
        DiskSizeBytes = 64UL * 1024 * 1024,
        PartitionNumber = 1,
        VolumeGuid = @"\\?\Volume{abcdef12-3456-7890-abcd-ef1234567890}\",
        DriveLetter = 'V',
        FileSystem = "NTFS",
    };
}

internal sealed class SyncProgress<T> : IProgress<T>
{
    public ConcurrentQueue<T> Items { get; } = new();
    public void Report(T value) => Items.Enqueue(value);
}

internal sealed class FakeDriveProvider : IDriveProvider
{
    public List<UsbVolumeInfo> Volumes { get; set; } = [];
    public Func<DriveIdentity, UsbVolumeInfo?>? FindOverride { get; set; }

    public Task<IReadOnlyList<UsbVolumeInfo>> EnumerateAllDiskVolumesAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult<IReadOnlyList<UsbVolumeInfo>>(Volumes.ToList());
    }

    public Task<UsbVolumeInfo?> FindByIdentityAsync(DriveIdentity identity, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (FindOverride is not null)
        {
            return Task.FromResult(FindOverride(identity));
        }

        var match = Volumes.FirstOrDefault(v =>
            string.Equals(v.DiskUniqueId, identity.DiskUniqueId, StringComparison.OrdinalIgnoreCase) &&
            (identity.VolumeGuid is null || string.Equals(v.VolumeGuid, identity.VolumeGuid, StringComparison.OrdinalIgnoreCase)));

        return Task.FromResult(match);
    }
}

internal sealed class FakeProcessRunner : IProcessRunner
{
    public List<(string Exe, IReadOnlyList<string> Args)> Invocations { get; } = [];
    public Func<string, IReadOnlyList<string>, IProgress<string>, CancellationToken, Task<int>>? Handler { get; set; }

    public Task<int> RunAsync(string exe, IReadOnlyList<string> args, IProgress<string> output, CancellationToken ct)
    {
        Invocations.Add((exe, args.ToList()));
        if (Handler is not null)
        {
            return Handler(exe, args, output, ct);
        }

        output.Report($"[fake] {exe} {string.Join(' ', args)}");
        return Task.FromResult(0);
    }
}

internal sealed class FakeStorageOperations : IStorageOperations
{
    public List<StorageRepairAction> RepairCalls { get; } = [];
    public List<(UsbVolumeInfo Volume, TargetFileSystem Fs, string Label, bool Quick)> FormatCalls { get; } = [];
    public List<(UsbVolumeInfo Volume, TargetFileSystem Fs, string Label, bool UseGpt)> WipeCalls { get; } = [];
    public List<UsbVolumeInfo> ClearReadOnlyCalls { get; } = [];

    public Func<UsbVolumeInfo, StorageRepairAction, CancellationToken, Task<StorageRepairResult>>? RepairHandler { get; set; }
    public Func<UsbVolumeInfo, TargetFileSystem, string, bool, CancellationToken, Task<StorageOperationResult>>? FormatHandler { get; set; }
    public Func<UsbVolumeInfo, TargetFileSystem, string, bool, CancellationToken, Task<StorageOperationResult>>? WipeHandler { get; set; }
    public Func<UsbVolumeInfo, CancellationToken, Task<StorageOperationResult>>? ClearReadOnlyHandler { get; set; }

    public Task<StorageRepairResult> RepairVolumeAsync(
        UsbVolumeInfo volume,
        StorageRepairAction action,
        IProgress<string> output,
        CancellationToken ct)
    {
        RepairCalls.Add(action);
        if (RepairHandler is not null)
        {
            return RepairHandler(volume, action, ct);
        }

        return Task.FromResult(new StorageRepairResult(0, VolumeRepairStatus.ScanNoErrorsFound, false, "No errors found."));
    }

    public Task<StorageOperationResult> FormatVolumeAsync(
        UsbVolumeInfo volume,
        TargetFileSystem fileSystem,
        string volumeLabel,
        bool quickFormat,
        IProgress<string> output,
        CancellationToken ct,
        uint? allocationUnitSizeBytes = null)
    {
        FormatCalls.Add((volume, fileSystem, volumeLabel, quickFormat));
        if (FormatHandler is not null)
        {
            return FormatHandler(volume, fileSystem, volumeLabel, quickFormat, ct);
        }

        return Task.FromResult(new StorageOperationResult(true, 0, "Formatted successfully.", volume.VolumeGuid, volume.DriveLetter));
    }

    public Task<StorageOperationResult> ClearInitializeAndFormatDiskAsync(
        UsbVolumeInfo volume,
        TargetFileSystem fileSystem,
        string volumeLabel,
        bool useGpt,
        IProgress<string> output,
        CancellationToken ct,
        uint? allocationUnitSizeBytes = null)
    {
        WipeCalls.Add((volume, fileSystem, volumeLabel, useGpt));
        if (WipeHandler is not null)
        {
            return WipeHandler(volume, fileSystem, volumeLabel, useGpt, ct);
        }

        return Task.FromResult(new StorageOperationResult(true, 0, "Wiped and formatted.", volume.VolumeGuid, volume.DriveLetter));
    }

    public Task<StorageOperationResult> ClearDiskReadOnlyAsync(
        UsbVolumeInfo volume,
        IProgress<string> output,
        CancellationToken ct)
    {
        ClearReadOnlyCalls.Add(volume);
        if (ClearReadOnlyHandler is not null)
        {
            return ClearReadOnlyHandler(volume, ct);
        }

        return Task.FromResult(new StorageOperationResult(true, 0, "Read-Only cleared.", volume.VolumeGuid, volume.DriveLetter));
    }
}

internal sealed class FakeMalwareScanner : IMalwareScanner
{
    public int CallCount { get; private set; }
    public Action? OnScan { get; set; }
    public MalwareScanResult ResultToReturn { get; set; } =
        new(MalwareScanStatus.Clean, 0, "MpCmdRun.exe", "Clean");

    public Task<MalwareScanResult> ScanVolumeAsync(UsbVolumeInfo volume, IProgress<string> output, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        CallCount++;
        OnScan?.Invoke();
        output.Report("[fake-defender] Clean");
        return Task.FromResult(ResultToReturn);
    }
}

internal sealed class FakeUnhideService : IUnhideService
{
    public int PreviewCallCount { get; private set; }
    public int ApplyCallCount { get; private set; }
    public bool LastDeleteFlaggedShortcuts { get; private set; }
    public Action? OnPreview { get; set; }
    public Func<UsbVolumeInfo, UnhidePlan>? PlanFactory { get; set; }

    public Task<UnhidePlan> BuildPreviewAsync(UsbVolumeInfo volume, IProgress<string> output, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        PreviewCallCount++;
        OnPreview?.Invoke();
        if (PlanFactory is not null)
        {
            return Task.FromResult(PlanFactory(volume));
        }

        var root = volume.DriveRoot ?? @"E:\";
        var item = new UnhidePreviewItem(
            FullPath: Path.Combine(root, "Photos"),
            RelativePath: "Photos",
            IsDirectory: true,
            CurrentAttributes: FileAttributes.Directory | FileAttributes.Hidden | FileAttributes.System,
            ProposedAttributes: FileAttributes.Directory,
            HasSuspiciousShortcutSibling: true);

        return Task.FromResult(new UnhidePlan(
            volume.ToIdentity(),
            root,
            [item],
            [Path.Combine(root, "System Volume Information")],
            [Path.Combine(root, "Photos.lnk")]));
    }

    public Task<UnhideResult> ApplyUnhideAsync(
        UnhidePlan plan,
        bool deleteFlaggedShortcuts,
        IProgress<string> output,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        ApplyCallCount++;
        LastDeleteFlaggedShortcuts = deleteFlaggedShortcuts;
        var deleted = deleteFlaggedShortcuts ? plan.SuspiciousShortcuts.Count : 0;
        return Task.FromResult(new UnhideResult(plan.ItemsToUnhide.Count, 0, 0, [], deleted));
    }
}

internal sealed class FakeDeviceEjector : IDeviceEjector
{
    public List<UsbVolumeInfo> EjectCalls { get; } = [];
    public OperationResult ResultToReturn { get; set; } = OperationResult.Ok("Safely ejected.");

    public Task<OperationResult> SafeEjectAsync(UsbVolumeInfo volume, IProgress<string> output, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        EjectCalls.Add(volume);
        return Task.FromResult(ResultToReturn);
    }
}

internal sealed class FakeAuthenticodeVerifier : IAuthenticodeVerifier
{
    public AuthenticodeCheckResult ResultToReturn { get; set; } =
        new(AuthenticodeStatus.NotSigned, "Unsigned (fake).");

    public AuthenticodeCheckResult VerifyFile(string filePath) => ResultToReturn;
}

internal sealed class FakeDiskImager : IDiskImager
{
    public int CallCount { get; private set; }

    public Task<DiskImageResult> CreateImageAsync(
        UsbVolumeInfo volume,
        DiskImageRequest request,
        IProgress<string> output,
        IProgress<double>? percentProgress,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        CallCount++;
        percentProgress?.Report(100.0);
        return Task.FromResult(new DiskImageResult(
            Succeeded: true,
            CompletedWithBadSectors: false,
            TotalBytes: volume.DiskSizeBytes,
            BytesCopied: volume.DiskSizeBytes,
            BadSectorCount: 0,
            BadSectorOffsets: [],
            ImagePath: request.DestinationImagePath,
            BadSectorLogPath: request.DestinationImagePath + ".badsectors.log",
            Summary: "Fake image complete."));
    }
}

internal sealed class FakeAuditLogger : IAuditLogger
{
    public string LogFilePath => @"C:\ProgramData\UsbRepair\audit.jsonl";
    public List<AuditLogEntry> Entries { get; } = [];

    public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default)
    {
        Entries.Add(entry);
        return Task.CompletedTask;
    }
}

internal sealed class FakeMainView : IMainView
{
    public IReadOnlyList<UsbVolumeInfo> Volumes { get; private set; } = [];
    public IReadOnlyList<UsbVolumeInfo> DisplayedVolumes => Volumes;
    public UsbVolumeInfo? SelectedVolume { get; set; }
    public string CurrentLogText => string.Join(Environment.NewLine, Logs);
    public bool LastBusyState { get; private set; }
    public string LastStatus { get; private set; } = string.Empty;
    public string AuditPath { get; private set; } = string.Empty;
    public string? OpenedAuditLogPath { get; private set; }
    public int OpenAntivirusCallCount { get; private set; }
    public UsbVolumeInfo? LastAntivirusSelectedVolume { get; private set; }
    public List<string> Logs { get; } = [];
    public List<(string Kind, string Title, string Message)> Alerts { get; } = [];

    public string? SaveImagePathResponse { get; set; }
    public bool ConfirmResumeImageResponse { get; set; }
    public string? ExportReportPathResponse { get; set; }
    public bool ConfirmDeepScanResponse { get; set; }
    public bool ConfirmImageOfferResponse { get; set; }
    public bool ConfirmUnhideResponse { get; set; }
    public bool DeleteFlaggedShortcutsResponse { get; set; }
    public FormatDialogResult? FormatDialogResponse { get; set; }
    public WipeDialogResult? WipeDialogResponse { get; set; }
    public bool ConfirmInstallUpdateResponse { get; set; }
    public bool ExitRequested { get; private set; }

    public void SetVolumes(IReadOnlyList<UsbVolumeInfo> volumes)
    {
        Volumes = volumes;
        if (SelectedVolume is null && volumes.Count > 0)
        {
            SelectedVolume = volumes[0];
        }
    }

    public void SetBusy(bool isBusy, string statusText)
    {
        LastBusyState = isBusy;
        LastStatus = statusText;
    }

    public void SetStatus(string statusText) => LastStatus = statusText;
    public void SetProgress(double? percent) { }
    public void SetAuditLogPath(string path) => AuditPath = path;
    public void AppendLog(string message) => Logs.Add(message);
    public void ClearLog() => Logs.Clear();

    public string? PromptSaveImagePath(UsbVolumeInfo volume) => SaveImagePathResponse;
    public bool ConfirmResumeExistingImage(string imagePath) => ConfirmResumeImageResponse;
    public string? PromptExportReportPath() => ExportReportPathResponse;
    public void OpenAuditLogViewer(string auditLogPath) => OpenedAuditLogPath = auditLogPath;
    public void OpenAntivirusScanner(RepairService repairService, IReadOnlyList<UsbVolumeInfo> volumes, UsbVolumeInfo? selectedVolume)
    {
        OpenAntivirusCallCount++;
        LastAntivirusSelectedVolume = selectedVolume;
    }
    public bool ConfirmDeepBadSectorRecovery(UsbVolumeInfo volume) => ConfirmDeepScanResponse;
    public bool ConfirmImageBeforeRepairOffer(UsbVolumeInfo volume) => ConfirmImageOfferResponse;
    public UnhideConfirmResult ConfirmUnhidePlan(UnhidePreparation preparation) =>
        new(ConfirmUnhideResponse, ConfirmUnhideResponse && DeleteFlaggedShortcutsResponse);
    public FormatDialogResult? PromptFormatConfirmation(UsbVolumeInfo volume) => FormatDialogResponse;
    public WipeDialogResult? PromptWipeConfirmation(UsbVolumeInfo volume) => WipeDialogResponse;
    public bool ConfirmInstallUpdate(Version currentVersion, AppUpdateInfo update, bool willUseMsi) => ConfirmInstallUpdateResponse;
    public void RequestApplicationExit() => ExitRequested = true;

    public void ShowInfo(string title, string message) => Alerts.Add(("Info", title, message));
    public void ShowWarning(string title, string message) => Alerts.Add(("Warning", title, message));
    public void ShowError(string title, string message) => Alerts.Add(("Error", title, message));
}

internal sealed class FakeAppUpdater : IAppUpdater
{
    public UpdateCheckResult CheckResult { get; set; } = new(
        Succeeded: true,
        IsUpdateAvailable: false,
        CurrentVersion: new Version(1, 1, 0),
        Update: null,
        Message: "Up to date (v1.1.0).");

    public UpdateDownloadResult? DownloadResult { get; set; }
    public List<UpdateLaunchPlan> LaunchedPlans { get; } = [];
    public int DownloadCallCount { get; private set; }

    public Task<UpdateCheckResult> CheckForUpdatesAsync(Version currentVersion, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult(CheckResult);
    }

    public Task<UpdateDownloadResult> DownloadAndVerifyUpdateAsync(
        AppUpdateInfo update,
        bool preferMsi,
        IProgress<string> output,
        IProgress<double>? percentProgress,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        DownloadCallCount++;
        percentProgress?.Report(100.0);
        var result = DownloadResult ?? new UpdateDownloadResult(
            Succeeded: true,
            InstallMode: preferMsi ? UpdateInstallMode.MsiUpgrade : UpdateInstallMode.PortableExecutableReplace,
            DownloadedFilePath: preferMsi ? @"C:\Temp\UsbRepair-2.0.0-win-x64.msi" : @"C:\Temp\UsbRepair.exe",
            VerifiedSha256Hex: new string('a', 64),
            Update: update,
            Message: "Verified fake update.");
        return Task.FromResult(result);
    }

    public UpdateLaunchPlan PrepareInstallLaunch(UpdateDownloadResult downloaded, string currentProcessPath, int currentProcessId) =>
        new(downloaded.InstallMode, "msiexec.exe", ["/i", downloaded.DownloadedFilePath, "/qb"], "Fake launch plan");

    public void LaunchUpdate(UpdateLaunchPlan plan) => LaunchedPlans.Add(plan);
}
