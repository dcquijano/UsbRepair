using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;
using UsbRepair.Core.Safety;
using UsbRepair.Core.Services;
using UsbRepair.Tests.Fakes;

namespace UsbRepair.Tests.Unit;

public sealed class RepairServiceTests
{
    private readonly FakeDriveProvider _driveProvider = new();
    private readonly FakeStorageOperations _storageOps = new();
    private readonly FakeProcessRunner _processRunner = new();
    private readonly FakeMalwareScanner _malwareScanner = new();
    private readonly FakeUnhideService _unhideService = new();
    private readonly FakeDiskImager _diskImager = new();
    private readonly FakeDeviceEjector _deviceEjector = new();
    private readonly FakeAuditLogger _auditLogger = new();
    private readonly SyncProgress<string> _log = new();

    private RepairService CreateService() => new(
        _driveProvider,
        _storageOps,
        _processRunner,
        _malwareScanner,
        _unhideService,
        _diskImager,
        new SafetyGuard(new SafetyGuardOptions { SystemDriveSelector = "C:" }),
        _auditLogger,
        deviceEjector: _deviceEjector);

    [Fact]
    public async Task ListSafeUsbVolumesAsync_IncludesUsbSsdAndExcludesBootSystemSataVhdx()
    {
        _driveProvider.Volumes =
        [
            TestVolumes.SystemNvmeDisk(),
            TestVolumes.InternalSataDataDisk(),
            TestVolumes.VirtualVhdxDisk(),
            TestVolumes.SafeUsbFlash(),
            TestVolumes.SafeUsbSsd(),
        ];

        var safe = await CreateService().ListSafeUsbVolumesAsync();

        Assert.Equal(2, safe.Count);
        Assert.Contains(safe, v => v.DiskUniqueId == "USB-FLASH-UID-001");
        Assert.Contains(safe, v => v.DiskUniqueId == "USB-SSD-UID-002");
    }

    [Fact]
    public async Task FormatVolumeAsync_ReverifiesAndBlocksIfDriveLetterShiftedAfterListing()
    {
        var listed = TestVolumes.SafeUsbFlash(driveLetter: 'E');
        var shiftedLive = listed with { DriveLetter = 'G' };
        _driveProvider.Volumes = [shiftedLive];

        var req = new FormatRequest(
            Target: listed.ToIdentity(),
            FileSystem: TargetFileSystem.ExFat,
            VolumeLabel: "BACKUP",
            QuickFormat: true,
            ConfirmationToken: "E:");

        var res = await CreateService().FormatVolumeAsync(req, _log, CancellationToken.None);

        Assert.False(res.Succeeded);
        Assert.Empty(_storageOps.FormatCalls);
        Assert.Contains(_auditLogger.Entries, e => e.Outcome == "BlockedBySafetyGuard");
    }

    [Fact]
    public async Task FormatVolumeAsync_BlocksFat32Above32GbAndAllowsExFatWithAudit()
    {
        var largeUsb = TestVolumes.SafeUsbSsd(driveLetter: 'F', sizeBytes: 128UL * 1024 * 1024 * 1024);
        _driveProvider.Volumes = [largeUsb];
        var service = CreateService();

        var fat32Res = await service.FormatVolumeAsync(
            new FormatRequest(largeUsb.ToIdentity(), TargetFileSystem.Fat32, "BIG", true, "F:"),
            _log,
            CancellationToken.None);

        Assert.False(fat32Res.Succeeded);
        Assert.Empty(_storageOps.FormatCalls);

        var exFatRes = await service.FormatVolumeAsync(
            new FormatRequest(largeUsb.ToIdentity(), TargetFileSystem.ExFat, "BIG", true, "F:"),
            _log,
            CancellationToken.None);

        Assert.True(exFatRes.Succeeded);
        Assert.Single(_storageOps.FormatCalls);
        Assert.Contains(_auditLogger.Entries, e =>
            e.Action == "FormatVolume" &&
            e.Outcome == "Succeeded" &&
            e.DiskSerial == "SN-T7-999");
    }

    [Fact]
    public async Task RepairVolumeAsync_EscalatesScanToSpotFixWhenRequestedByStorageApi()
    {
        var usb = TestVolumes.SafeUsbFlash();
        _driveProvider.Volumes = [usb];
        _storageOps.RepairHandler = (_, action, _) => action switch
        {
            StorageRepairAction.Scan => Task.FromResult(
                new StorageRepairResult(0, VolumeRepairStatus.ScanErrorsFoundNeedSpotFix, false, "Needs SpotFix")),
            StorageRepairAction.SpotFix => Task.FromResult(
                new StorageRepairResult(0, VolumeRepairStatus.ErrorsFixed, false, "SpotFix repaired volume")),
            _ => throw new InvalidOperationException("Unexpected action"),
        };

        var res = await CreateService().RepairVolumeAsync(usb.ToIdentity(), RepairMode.ScanAndFix, _log, CancellationToken.None);

        Assert.True(res.Succeeded);
        Assert.Equal([StorageRepairAction.Scan, StorageRepairAction.SpotFix], _storageOps.RepairCalls);
        Assert.Empty(_processRunner.Invocations);
    }

    [Fact]
    public async Task RepairVolumeAsync_FallsBackToChkdskWhenStorageApiUnsupportedAndInterpretsExitCode()
    {
        var usb = TestVolumes.SafeUsbFlash(driveLetter: 'E');
        _driveProvider.Volumes = [usb];
        _storageOps.RepairHandler = (_, _, _) =>
            Task.FromResult(new StorageRepairResult(43022, VolumeRepairStatus.Unknown, IsUnsupported: true, "Not supported"));

        _processRunner.Handler = (_, _, _, _) => Task.FromResult(3);

        var res = await CreateService().RepairVolumeAsync(usb.ToIdentity(), RepairMode.ScanAndFix, _log, CancellationToken.None);

        Assert.False(res.Succeeded);
        Assert.NotNull(res.Value);
        Assert.True(res.Value.UsedChkdskFallback);
        Assert.Equal(ChkdskOutcome.CouldNotCheckOrFix, res.Value.ChkdskStatus);
        Assert.True(res.Value.SuggestImagingFirst);
        Assert.Single(_processRunner.Invocations);
        Assert.Equal(Path.Combine(Environment.SystemDirectory, "chkdsk.exe"), _processRunner.Invocations[0].Exe);
        Assert.Equal(["E:", "/f", "/x"], _processRunner.Invocations[0].Args);
    }

    [Theory]
    [InlineData(0, true, ChkdskOutcome.NoErrors, false)]
    [InlineData(1, true, ChkdskOutcome.ErrorsFixed, false)]
    [InlineData(2, true, ChkdskOutcome.CleanupNeededOrPerformed, false)]
    [InlineData(3, false, ChkdskOutcome.CouldNotCheckOrFix, true)]
    public void InterpretChkdskExitCode_MapsAllDocumentedCodes(
        int code,
        bool expectedSuccess,
        ChkdskOutcome expectedOutcome,
        bool expectedSuggestImage)
    {
        var outcome = RepairService.InterpretChkdskExitCode(code);
        Assert.Equal(expectedSuccess, outcome.Succeeded);
        Assert.Equal(expectedOutcome, outcome.ChkdskStatus);
        Assert.Equal(expectedSuggestImage, outcome.SuggestImagingFirst);
    }

    [Fact]
    public async Task PrepareUnhideAsync_RunsMalwareScanBeforeBuildingPreview()
    {
        var usb = TestVolumes.SafeUsbFlash(driveLetter: 'E');
        _driveProvider.Volumes = [usb];

        var order = new List<string>();
        _malwareScanner.OnScan = () => order.Add("MalwareScan");
        _unhideService.OnPreview = () => order.Add("UnhidePreview");

        var res = await CreateService().PrepareUnhideAsync(usb.ToIdentity(), runMalwareScanFirst: true, _log, CancellationToken.None);

        Assert.True(res.Succeeded);
        Assert.Equal(["MalwareScan", "UnhidePreview"], order);
        Assert.Equal(0, _unhideService.ApplyCallCount);
    }

    [Fact]
    public async Task WipeAndFormatDiskAsync_RequiresExactConfirmationAndAudits()
    {
        var usb = TestVolumes.SafeUsbFlash();
        _driveProvider.Volumes = [usb];
        var service = CreateService();

        var bad = await service.WipeAndFormatDiskAsync(
            new WipeDiskRequest(usb.ToIdentity(), TargetFileSystem.ExFat, "NEWUSB", UseGpt: false, ConfirmationToken: "E:"),
            _log,
            CancellationToken.None);
        Assert.False(bad.Succeeded);
        Assert.Empty(_storageOps.WipeCalls);

        var ok = await service.WipeAndFormatDiskAsync(
            new WipeDiskRequest(usb.ToIdentity(), TargetFileSystem.ExFat, "NEWUSB", UseGpt: false, ConfirmationToken: "WIPE DISK 2"),
            _log,
            CancellationToken.None);
        Assert.True(ok.Succeeded);
        Assert.Single(_storageOps.WipeCalls);
        Assert.Contains(_auditLogger.Entries, e => e.Action == "WipeDisk" && e.Outcome == "Succeeded");
    }

    [Fact]
    public async Task ClearReadOnlyAndSafeEject_ReverifyAndRecordAuditEntries()
    {
        var readOnlyUsb = TestVolumes.SafeUsbFlash() with { IsReadOnly = true };
        _driveProvider.Volumes = [readOnlyUsb];
        var service = CreateService();

        var roRes = await service.ClearReadOnlyAttributeAsync(readOnlyUsb.ToIdentity(), _log, CancellationToken.None);
        Assert.True(roRes.Succeeded);
        Assert.Single(_storageOps.ClearReadOnlyCalls);
        Assert.Contains(_auditLogger.Entries, e => e.Action == "ClearReadOnly" && e.Outcome == "Succeeded");

        var ejectRes = await service.SafeEjectAsync(readOnlyUsb.ToIdentity(), _log, CancellationToken.None);
        Assert.True(ejectRes.Succeeded);
        Assert.Single(_deviceEjector.EjectCalls);
        Assert.Contains(_auditLogger.Entries, e => e.Action == "SafeEject" && e.Outcome == "Succeeded");
    }

    [Fact]
    public async Task RepairVolumeAsync_BlocksBitLockerLockedVolumeWithClearMessage()
    {
        var locked = TestVolumes.SafeUsbFlash() with { IsBitLockerLocked = true, BitLockerStatus = "BitLocker Locked" };
        _driveProvider.Volumes = [locked];

        var res = await CreateService().RepairVolumeAsync(locked.ToIdentity(), RepairMode.ScanAndFix, _log, CancellationToken.None);

        Assert.False(res.Succeeded);
        Assert.Contains("BitLocker", res.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(_storageOps.RepairCalls);
    }

    [Fact]
    public async Task RepairVolumeAsync_DeepScanWithoutDriveLetterFailsGracefully()
    {
        var unmounted = TestVolumes.SafeUsbFlash(driveLetter: null);
        _driveProvider.Volumes = [unmounted];

        var res = await CreateService().RepairVolumeAsync(unmounted.ToIdentity(), RepairMode.DeepBadSectorRecovery, _log, CancellationToken.None);

        Assert.False(res.Succeeded);
        Assert.Empty(_processRunner.Invocations);
    }

    [Fact]
    public async Task RepairVolumeAsync_EscalatesSpotFixToOfflineWhenRequested()
    {
        var usb = TestVolumes.SafeUsbFlash();
        _driveProvider.Volumes = [usb];
        _storageOps.RepairHandler = (_, action, _) => action switch
        {
            StorageRepairAction.Scan => Task.FromResult(
                new StorageRepairResult(0, VolumeRepairStatus.ScanErrorsFoundNeedSpotFix, false, "Needs SpotFix")),
            StorageRepairAction.SpotFix => Task.FromResult(
                new StorageRepairResult(0, VolumeRepairStatus.NeedOfflineScanAndFix, false, "Needs Offline")),
            StorageRepairAction.OfflineScanAndFix => Task.FromResult(
                new StorageRepairResult(0, VolumeRepairStatus.ErrorsFixed, false, "Offline fixed")),
            _ => throw new InvalidOperationException("Unexpected action"),
        };

        var res = await CreateService().RepairVolumeAsync(usb.ToIdentity(), RepairMode.ScanAndFix, _log, CancellationToken.None);

        Assert.True(res.Succeeded);
        Assert.Equal(
            [StorageRepairAction.Scan, StorageRepairAction.SpotFix, StorageRepairAction.OfflineScanAndFix],
            _storageOps.RepairCalls);
    }

    [Fact]
    public async Task CreateDiskImageAsync_BlocksSavingOntoSiblingPartitionOfSameDisk()
    {
        var part1 = TestVolumes.SafeUsbFlash(driveLetter: 'E') with { PartitionNumber = 1 };
        var part2 = TestVolumes.SafeUsbFlash(driveLetter: 'G') with
        {
            PartitionNumber = 2,
            VolumeGuid = @"\\?\Volume{22222222-3333-4444-5555-666666666666}\",
        };
        _driveProvider.Volumes = [part1, part2];

        var res = await CreateService().CreateDiskImageAsync(
            new DiskImageRequest(part1.ToIdentity(), @"G:\backup.img"),
            _log,
            null,
            CancellationToken.None);

        Assert.False(res.Succeeded);
        Assert.Equal(0, _diskImager.CallCount);
    }

    [Fact]
    public async Task RepairVolumeAsync_ScanOnlyFallsBackToReadOnlyChkdskWhenStorageReturnsUnknownStatus()
    {
        var usb = TestVolumes.SafeUsbFlash(driveLetter: 'E');
        _driveProvider.Volumes = [usb];
        _storageOps.RepairHandler = (_, _, _) =>
            Task.FromResult(new StorageRepairResult(0, VolumeRepairStatus.Unknown, IsUnsupported: true, "Unrecognized status"));
        _processRunner.Handler = (_, _, _, _) => Task.FromResult(0);

        var res = await CreateService().RepairVolumeAsync(usb.ToIdentity(), RepairMode.ScanOnly, _log, CancellationToken.None);

        Assert.True(res.Succeeded);
        Assert.Single(_processRunner.Invocations);
        Assert.Equal(["E:"], _processRunner.Invocations[0].Args);
    }
}
