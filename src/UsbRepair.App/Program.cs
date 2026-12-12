using UsbRepair.App.Presenters;
using UsbRepair.App.Views;
using UsbRepair.Core.Safety;
using UsbRepair.Core.Services;

namespace UsbRepair.App;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        ApplicationConfiguration.Initialize();

        var processRunner = new ProcessRunner();
        var driveProvider = new WmiDriveProvider();
        var storageOperations = new WmiStorageOperations();
        var malwareScanner = new DefenderMalwareScanner(processRunner);
        var unhideService = new UnhideService();
        var diskImager = new RawDiskImager();
        var safetyGuard = new SafetyGuard(new SafetyGuardOptions());

        using var auditLogger = new JsonLinesAuditLogger();
        using var appUpdater = new GitHubAppUpdater();
        var repairService = new RepairService(
            driveProvider,
            storageOperations,
            processRunner,
            malwareScanner,
            unhideService,
            diskImager,
            safetyGuard,
            auditLogger);

        using var mainForm = new MainForm();
        using var presenter = new MainPresenter(mainForm, repairService, appUpdater: appUpdater);
        mainForm.AttachPresenter(presenter);

        Application.Run(mainForm);
    }
}
