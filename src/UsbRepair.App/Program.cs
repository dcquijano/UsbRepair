using UsbRepair.App.Presenters;
using UsbRepair.App.Views;
using UsbRepair.Core.Safety;
using UsbRepair.Core.Services;

namespace UsbRepair.App;

internal static class Program
{
    private const string SingleInstanceMutexName = @"Global\UsbRepairTool_SingleInstance_Mutex";

    [STAThread]
    private static void Main()
    {
        ApplicationConfiguration.Initialize();

        using var instanceMutex = TryAcquireSingleInstanceMutex(out var createdNew);
        if (!createdNew)
        {
            MessageBox.Show(
                "USB Repair Tool is already running.\n\nClose the existing window before opening another instance to prevent conflicting drive operations.",
                "USB Repair Tool — Already Running",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) => HandleUnhandledException("UI Thread", e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
            HandleUnhandledException("AppDomain", e.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, e) =>
        {
            WriteCrashLog("UnobservedTask", e.Exception);
            e.SetObserved();
        };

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

    private static Mutex TryAcquireSingleInstanceMutex(out bool createdNew)
    {
        try
        {
            return new Mutex(initiallyOwned: true, SingleInstanceMutexName, out createdNew);
        }
        catch (UnauthorizedAccessException)
        {
            return new Mutex(initiallyOwned: true, @"Local\UsbRepairTool_SingleInstance_Mutex", out createdNew);
        }
    }

    private static void HandleUnhandledException(string source, Exception? ex)
    {
        WriteCrashLog(source, ex);
        var detail = ex?.Message ?? "An unexpected fatal error occurred.";
        MessageBox.Show(
            $"An unexpected error occurred ({source}):\n\n{detail}",
            "USB Repair Tool — Unexpected Error",
            MessageBoxButtons.OK,
            MessageBoxIcon.Error);
    }

    private static void WriteCrashLog(string source, Exception? ex)
    {
        try
        {
            var baseDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "UsbRepair");
            Directory.CreateDirectory(baseDir);
            var crashPath = Path.Combine(baseDir, "crash.log");
            var entry = $"[{DateTimeOffset.UtcNow:O}] [{source}] {ex}{Environment.NewLine}{new string('-', 72)}{Environment.NewLine}";
            File.AppendAllText(crashPath, entry);
        }
        catch (Exception logEx) when (logEx is IOException or UnauthorizedAccessException)
        {
        }
    }
}
