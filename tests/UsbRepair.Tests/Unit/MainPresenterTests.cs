using UsbRepair.App.Presenters;
using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;
using UsbRepair.Core.Safety;
using UsbRepair.Core.Services;
using UsbRepair.Tests.Fakes;

namespace UsbRepair.Tests.Unit;

public sealed class MainPresenterTests
{
    private readonly FakeDriveProvider _driveProvider = new();
    private readonly FakeStorageOperations _storageOps = new();
    private readonly FakeProcessRunner _processRunner = new();
    private readonly FakeMalwareScanner _malwareScanner = new();
    private readonly FakeUnhideService _unhideService = new();
    private readonly FakeDiskImager _diskImager = new();
    private readonly FakeDeviceEjector _deviceEjector = new();
    private readonly FakeAuditLogger _auditLogger = new();
    private readonly FakeAppUpdater _appUpdater = new();
    private readonly FakeMainView _view = new();

    private MainPresenter CreatePresenter()
    {
        var repairService = new RepairService(
            _driveProvider,
            _storageOps,
            _processRunner,
            _malwareScanner,
            _unhideService,
            _diskImager,
            new SafetyGuard(new SafetyGuardOptions { SystemDriveSelector = "C:" }),
            _auditLogger,
            deviceEjector: _deviceEjector);

        return new MainPresenter(
            _view,
            repairService,
            new SyncProgress<string>(),
            new SyncProgress<double>(),
            appUpdater: _appUpdater,
            currentVersion: new Version(1, 1, 0),
            currentProcessPathProvider: () => @"C:\Program Files\UsbRepair\UsbRepair.exe",
            currentProcessIdProvider: () => 4242);
    }

    [Fact]
    public async Task OnLoadAsync_PopulatesOnlySafeUsbVolumes()
    {
        _driveProvider.Volumes = [TestVolumes.SystemNvmeDisk(), TestVolumes.SafeUsbFlash()];
        using var presenter = CreatePresenter();

        await presenter.OnLoadAsync();

        Assert.Single(_view.Volumes);
        Assert.Equal("USB-FLASH-UID-001", _view.Volumes[0].DiskUniqueId);
        Assert.Equal(_auditLogger.LogFilePath, _view.AuditPath);
    }

    [Fact]
    public async Task OnScanClickedAsync_InvokesRepairAndRefreshesList()
    {
        var usb = TestVolumes.SafeUsbFlash();
        _driveProvider.Volumes = [usb];
        _view.SelectedVolume = usb;
        using var presenter = CreatePresenter();

        await presenter.OnScanClickedAsync(RepairMode.ScanAndFix);

        Assert.Single(_storageOps.RepairCalls);
        Assert.Contains(_view.Alerts, a => a.Kind == "Info" && a.Title == "Repair Complete");
    }

    [Fact]
    public async Task OnUnhideClickedAsync_RespectsUserDeclineAfterPreview()
    {
        var usb = TestVolumes.SafeUsbFlash();
        _driveProvider.Volumes = [usb];
        _view.SelectedVolume = usb;
        _view.ConfirmUnhideResponse = false;
        using var presenter = CreatePresenter();

        await presenter.OnUnhideClickedAsync();

        Assert.Equal(1, _malwareScanner.CallCount);
        Assert.Equal(1, _unhideService.PreviewCallCount);
        Assert.Equal(0, _unhideService.ApplyCallCount);
    }

    [Fact]
    public async Task OnFormatClickedAsync_SkipsFormatWhenDialogCancelledAndRunsWhenConfirmed()
    {
        var usb = TestVolumes.SafeUsbFlash(driveLetter: 'E');
        _driveProvider.Volumes = [usb];
        _view.SelectedVolume = usb;
        using var presenter = CreatePresenter();

        _view.FormatDialogResponse = null;
        await presenter.OnFormatClickedAsync();
        Assert.Empty(_storageOps.FormatCalls);

        _view.FormatDialogResponse = new FormatDialogResult(TargetFileSystem.ExFat, "NEW_USB", true, "E:");
        await presenter.OnFormatClickedAsync();
        Assert.Single(_storageOps.FormatCalls);
    }

    [Fact]
    public async Task OnCancelClicked_CancelsInFlightOperation()
    {
        var usb = TestVolumes.SafeUsbFlash();
        _driveProvider.Volumes = [usb];
        _view.SelectedVolume = usb;

        var enteredRepair = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _storageOps.RepairHandler = async (_, _, ct) =>
        {
            enteredRepair.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            return new StorageRepairResult(0, VolumeRepairStatus.NoErrorsFound, false, "done");
        };

        using var presenter = CreatePresenter();
        var scanTask = presenter.OnScanClickedAsync(RepairMode.ScanAndFix);

        await enteredRepair.Task.WaitAsync(TimeSpan.FromSeconds(5));
        presenter.OnCancelClicked();
        await scanTask.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.False(presenter.IsBusy);
        Assert.Contains(_auditLogger.Entries, e => e.Outcome == "Cancelled");
    }

    [Fact]
    public async Task OnCheckUpdatesClickedAsync_DownloadsLaunchesAndRequestsExitWhenConfirmed()
    {
        var update = new AppUpdateInfo(
            new Version(2, 0, 0),
            "v2.0.0",
            "USB Repair Tool v2.0.0",
            "Release notes",
            "https://github.com/dcquijano/UsbRepair/releases/tag/v2.0.0",
            "https://github.com/dcquijano/UsbRepair/releases/download/v2.0.0/UsbRepair-2.0.0-win-x64.msi",
            "UsbRepair-2.0.0-win-x64.msi",
            "https://github.com/dcquijano/UsbRepair/releases/download/v2.0.0/UsbRepair.exe",
            "UsbRepair.exe",
            "https://github.com/dcquijano/UsbRepair/releases/download/v2.0.0/SHA256SUMS.txt",
            DateTimeOffset.UtcNow);

        _appUpdater.CheckResult = new UpdateCheckResult(true, true, new Version(1, 1, 0), update, "Update available");
        _view.ConfirmInstallUpdateResponse = true;

        using var presenter = CreatePresenter();
        await presenter.OnCheckUpdatesClickedAsync();

        Assert.Equal(1, _appUpdater.DownloadCallCount);
        Assert.Single(_appUpdater.LaunchedPlans);
        Assert.True(_view.ExitRequested);
    }

    [Fact]
    public async Task OnClearReadOnlySafeEjectAndAutoRefresh_WorkCleanly()
    {
        var usb = TestVolumes.SafeUsbFlash();
        _driveProvider.Volumes = [usb];
        _view.SelectedVolume = usb;
        using var presenter = CreatePresenter();

        await presenter.OnClearReadOnlyClickedAsync();
        Assert.Single(_storageOps.ClearReadOnlyCalls);

        await presenter.OnSafeEjectClickedAsync();
        Assert.Single(_deviceEjector.EjectCalls);

        await presenter.OnDeviceTopologyChangedAsync();
        Assert.Single(_view.Volumes);

        presenter.OnOpenAuditLogClicked();
        Assert.Equal(_auditLogger.LogFilePath, _view.OpenedAuditLogPath);

        presenter.OnOpenAntivirusClicked();
        Assert.Equal(1, _view.OpenAntivirusCallCount);
        Assert.Equal(usb, _view.LastAntivirusSelectedVolume);
    }
}
