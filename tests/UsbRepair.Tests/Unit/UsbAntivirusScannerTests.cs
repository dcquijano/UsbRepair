using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows.Forms;
using UsbRepair.App.Views;
using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;
using UsbRepair.Core.Safety;
using UsbRepair.Core.Services;
using UsbRepair.Tests.Fakes;

namespace UsbRepair.Tests.Unit;

[Collection("WinForms")]
public sealed class UsbAntivirusScannerTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), $"UsbRepair_AvTest_{Guid.NewGuid():N}");
    private readonly string _quarantineRoot = Path.Combine(Path.GetTempPath(), $"UsbRepair_AvQuarantine_{Guid.NewGuid():N}");

    public UsbAntivirusScannerTests()
    {
        Directory.CreateDirectory(_tempRoot);
        Directory.CreateDirectory(_quarantineRoot);
    }

    [Fact]
    public void ScanDirectoryCore_CleanFolder_ReturnsCleanVerdict()
    {
        File.WriteAllText(Path.Combine(_tempRoot, "notes.txt"), "hello world, harmless document");
        File.WriteAllBytes(Path.Combine(_tempRoot, "photo.jpg"), [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10]);

        var report = UsbAntivirusScanner.ScanDirectoryCore(
            TestVolumes.SafeUsbFlash().ToIdentity(),
            _tempRoot,
            AntivirusScanMode.FullDeep,
            customSignaturePaths: null,
            progress: null,
            output: null,
            CancellationToken.None);

        Assert.Equal(AntivirusVerdict.Clean, report.Verdict);
        Assert.Empty(report.Findings);
        Assert.Equal(2, report.FilesScanned);
    }

    [Fact]
    public void ScanDirectoryCore_DetectsAutorunEicarDoubleExtShortcutPeScriptAndHiddenExe()
    {
        // 1. Malicious autorun.inf
        File.WriteAllText(
            Path.Combine(_tempRoot, "autorun.inf"),
            "[AutoRun]\r\nopen=hidden_worm.exe\r\n");

        // 2. Double extension
        File.WriteAllBytes(Path.Combine(_tempRoot, "Invoice.pdf.exe"), [0x01, 0x02, 0x03]);

        // 3. Hidden folder + shortcut-virus .lnk
        var hiddenFolder = Path.Combine(_tempRoot, "Photos");
        Directory.CreateDirectory(hiddenFolder);
        File.SetAttributes(hiddenFolder, FileAttributes.Directory | FileAttributes.Hidden | FileAttributes.System);
        var fakeLnk = new byte[128];
        fakeLnk[0] = 0x4C;
        var cmdBytes = Encoding.ASCII.GetBytes("cmd.exe /c start worm.vbs");
        Array.Copy(cmdBytes, 0, fakeLnk, 16, cmdBytes.Length);
        File.WriteAllBytes(Path.Combine(_tempRoot, "Photos.lnk"), fakeLnk);

        // 4. Disguised PE executable with .jpg extension
        var fakeJpg = new byte[128];
        fakeJpg[0] = (byte)'M';
        fakeJpg[1] = (byte)'Z';
        BitConverter.GetBytes(64).CopyTo(fakeJpg, 0x3C);
        fakeJpg[64] = (byte)'P';
        fakeJpg[65] = (byte)'E';
        fakeJpg[66] = 0;
        fakeJpg[67] = 0;
        File.WriteAllBytes(Path.Combine(_tempRoot, "vacation.jpg"), fakeJpg);

        // 5. Suspicious USB worm VBScript
        File.WriteAllText(
            Path.Combine(_tempRoot, "spread.vbs"),
            "Set fso = CreateObject(\"Scripting.FileSystemObject\")\r\nFor Each d In fso.Drives\r\n  If d.DriveType = 1 Then\r\n    Set sc = ws.CreateShortcut(d.Path & \"\\Docs.lnk\")\r\n  End If\r\nNext\r\n");

        // 6. Hidden executable
        var hiddenExe = Path.Combine(_tempRoot, "updater.exe");
        File.WriteAllBytes(hiddenExe, [0x4D, 0x5A, 0x90, 0x00]);
        File.SetAttributes(hiddenExe, FileAttributes.Hidden | FileAttributes.System);

        // 7. Protected folder should be skipped safely
        var sysVolInfo = Path.Combine(_tempRoot, "System Volume Information");
        Directory.CreateDirectory(sysVolInfo);
        File.WriteAllText(Path.Combine(sysVolInfo, "ignored.vbs"), "CreateShortcut autorun.inf");

        var report = UsbAntivirusScanner.ScanDirectoryCore(
            TestVolumes.SafeUsbFlash().ToIdentity(),
            _tempRoot,
            AntivirusScanMode.FullDeep,
            customSignaturePaths: null,
            progress: null,
            output: null,
            CancellationToken.None);

        Assert.Equal(AntivirusVerdict.ThreatsDetected, report.Verdict);
        Assert.Contains(report.Findings, f => f.RelativePath == "autorun.inf" && f.Severity == ThreatSeverity.Critical);
        Assert.Contains(report.Findings, f => f.RelativePath == "Invoice.pdf.exe" && f.Category == ThreatCategory.DoubleExtension);
        Assert.Contains(report.Findings, f => f.RelativePath == "Photos.lnk" && f.Category == ThreatCategory.ShortcutVirus && f.Severity == ThreatSeverity.Critical);
        Assert.Contains(report.Findings, f => f.RelativePath == "vacation.jpg" && f.Category == ThreatCategory.DisguisedExecutable);
        Assert.Contains(report.Findings, f => f.RelativePath == "spread.vbs" && f.Category == ThreatCategory.SuspiciousScript);
        Assert.Contains(report.Findings, f => f.RelativePath == "updater.exe" && f.Category == ThreatCategory.HiddenExecutable);
        Assert.DoesNotContain(report.Findings, f => f.RelativePath.Contains("System Volume Information", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void ContainsEicarSignature_MatchesStandardTestStringInMemory()
    {
        // Construct at runtime so host real-time antivirus does not quarantine the test assembly or temp file.
        var eicar = string.Concat(
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
            "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!",
            "$H+H*");
        Assert.True(UsbAntivirusScanner.ContainsEicarSignature(Encoding.ASCII.GetBytes(eicar)));
        Assert.False(UsbAntivirusScanner.ContainsEicarSignature(Encoding.ASCII.GetBytes("harmless file content")));
    }

    [Fact]
    public void ScanDirectoryCore_LoadsCustomSha256Signatures()
    {
        var payloadPath = Path.Combine(_tempRoot, "sample.bin");
        var payloadBytes = Encoding.UTF8.GetBytes("custom-malware-sample-bytes-123");
        File.WriteAllBytes(payloadPath, payloadBytes);
        var sha256 = Convert.ToHexStringLower(SHA256.HashData(payloadBytes));

        var sigFile = Path.Combine(_quarantineRoot, "signatures.txt");
        File.WriteAllText(sigFile, $"# comment\r\n{sha256}|Custom.TestTrojan\r\n");

        var report = UsbAntivirusScanner.ScanDirectoryCore(
            TestVolumes.SafeUsbFlash().ToIdentity(),
            _tempRoot,
            AntivirusScanMode.FullDeep,
            customSignaturePaths: [sigFile],
            progress: null,
            output: null,
            CancellationToken.None);

        Assert.Equal(1, report.CustomSignaturesLoaded);
        var hit = Assert.Single(report.Findings);
        Assert.Equal(ThreatCategory.KnownSignature, hit.Category);
        Assert.Equal(ThreatSeverity.Critical, hit.Severity);
        Assert.Equal("Custom.TestTrojan", hit.ThreatName);
        Assert.Equal(sha256, hit.Sha256Hex);
    }

    [Fact]
    public void QuarantineAndDeleteCore_RespectBoundariesAndWriteManifest()
    {
        var threatPath = Path.Combine(_tempRoot, "bad.vbs");
        File.WriteAllText(threatPath, "attrib +h +s\r\nCreateShortcut");
        File.SetAttributes(threatPath, FileAttributes.ReadOnly | FileAttributes.Hidden);

        var outsidePath = Path.Combine(_quarantineRoot, "do-not-touch.txt");
        File.WriteAllText(outsidePath, "safe outside file");

        var threatFinding = new AntivirusThreatFinding(
            threatPath,
            "bad.vbs",
            ThreatCategory.SuspiciousScript,
            ThreatSeverity.High,
            "Heuristic.SuspiciousScript",
            "test",
            "quarantine",
            28,
            null,
            true);

        var outsideFinding = new AntivirusThreatFinding(
            outsidePath,
            "..\\outside.txt",
            ThreatCategory.SuspiciousScript,
            ThreatSeverity.High,
            "Evil",
            "test",
            "quarantine",
            17,
            null,
            false);

        var qResult = UsbAntivirusScanner.QuarantineCore(
            TestVolumes.SafeUsbFlash().ToIdentity(),
            _tempRoot,
            [threatFinding, outsideFinding],
            _quarantineRoot,
            output: null,
            CancellationToken.None);

        Assert.Equal(1, qResult.SucceededCount);
        Assert.Equal(1, qResult.SkippedCount);
        Assert.Equal(0, qResult.FailedCount);
        Assert.False(File.Exists(threatPath));
        Assert.True(File.Exists(outsidePath));
        Assert.NotNull(qResult.QuarantineDirectory);

        var manifestPath = Path.Combine(qResult.QuarantineDirectory!, "manifest.json");
        Assert.True(File.Exists(manifestPath));
        var entries = JsonSerializer.Deserialize<List<QuarantineManifestEntry>>(File.ReadAllText(manifestPath));
        Assert.NotNull(entries);
        Assert.Single(entries!);
        Assert.Equal(threatPath, entries![0].OriginalPath);
        Assert.EndsWith(".quarantined", entries[0].QuarantineFileName, StringComparison.Ordinal);

        // Now verify DeleteCore
        var deleteTarget = Path.Combine(_tempRoot, "delete-me.exe");
        File.WriteAllBytes(deleteTarget, [0x4D, 0x5A]);
        File.SetAttributes(deleteTarget, FileAttributes.ReadOnly | FileAttributes.Hidden);

        var delFinding = threatFinding with { FullPath = deleteTarget, RelativePath = "delete-me.exe" };
        var dResult = UsbAntivirusScanner.DeleteCore(_tempRoot, [delFinding, outsideFinding], null, CancellationToken.None);

        Assert.Equal(1, dResult.SucceededCount);
        Assert.Equal(1, dResult.SkippedCount);
        Assert.False(File.Exists(deleteTarget));
        Assert.True(File.Exists(outsidePath));
    }

    [Fact]
    public async Task RepairService_RunAntivirusScanAsync_ElevatesVerdictWhenDefenderFindsThreatsAndLogsAudit()
    {
        var usb = TestVolumes.SafeUsbFlash();
        var driveProvider = new FakeDriveProvider { Volumes = [usb] };
        var malwareScanner = new FakeMalwareScanner
        {
            ResultToReturn = new MalwareScanResult(MalwareScanStatus.ThreatsDetected, 2, "MpCmdRun.exe", "Trojan detected"),
        };
        var auditLogger = new FakeAuditLogger();
        var fakeAv = new FakeUsbAntivirusScanner(usb.ToIdentity(), AntivirusVerdict.Clean, []);

        var service = new RepairService(
            driveProvider,
            new FakeStorageOperations(),
            new FakeProcessRunner(),
            malwareScanner,
            new FakeUnhideService(),
            new FakeDiskImager(),
            new SafetyGuard(new SafetyGuardOptions { SystemDriveSelector = "C:" }),
            auditLogger,
            antivirusScanner: fakeAv);

        var result = await service.RunAntivirusScanAsync(
            usb.ToIdentity(),
            AntivirusScanMode.Quick,
            includeDefenderScan: true,
            progress: null,
            new SyncProgress<string>(),
            CancellationToken.None);

        Assert.True(result.Succeeded);
        Assert.NotNull(result.Value);
        Assert.Equal(AntivirusVerdict.ThreatsDetected, result.Value!.Verdict);
        Assert.Equal(1, malwareScanner.CallCount);
        Assert.Contains(auditLogger.Entries, e => e.Action == "AntivirusScan" && e.Outcome == "ThreatsDetected");
    }

    [Fact]
    public void UsbAntivirusForm_CreatesCleanlyWithEmptyAndPopulatedDriveLists()
    {
        var usb = TestVolumes.SafeUsbFlash();
        var service = new RepairService(
            new FakeDriveProvider { Volumes = [usb] },
            new FakeStorageOperations(),
            new FakeProcessRunner(),
            new FakeMalwareScanner(),
            new FakeUnhideService(),
            new FakeDiskImager(),
            new SafetyGuard(new SafetyGuardOptions { SystemDriveSelector = "C:" }),
            new FakeAuditLogger(),
            antivirusScanner: new FakeUsbAntivirusScanner(usb.ToIdentity(), AntivirusVerdict.Clean, []));

        RunOnStaThread(() =>
        {
            using var emptyForm = new UsbAntivirusForm(service, [], null);
            emptyForm.CreateControl();
            emptyForm.PerformLayout();

            using var populatedForm = new UsbAntivirusForm(service, [usb], usb);
            populatedForm.CreateControl();
            populatedForm.PerformLayout();
        });
    }

    private static void RunOnStaThread(Action action)
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                action();
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                failure = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        if (failure is not null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failure).Throw();
        }
    }

    public void Dispose()
    {
        TryDeleteDir(_tempRoot);
        TryDeleteDir(_quarantineRoot);
    }

    private static void TryDeleteDir(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                foreach (var entry in Directory.EnumerateFileSystemEntries(path, "*", SearchOption.AllDirectories))
                {
                    File.SetAttributes(entry, File.GetAttributes(entry) & ~(FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System));
                }

                Directory.Delete(path, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private sealed class FakeUsbAntivirusScanner(
        DriveIdentity target,
        AntivirusVerdict verdict,
        IReadOnlyList<AntivirusThreatFinding> findings) : IUsbAntivirusScanner
    {
        public string QuarantineRootDirectory => @"C:\ProgramData\UsbRepair\Quarantine";

        public Task<AntivirusScanReport> ScanVolumeAsync(
            UsbVolumeInfo volume,
            AntivirusScanMode mode,
            IProgress<AntivirusScanProgress>? progress,
            IProgress<string>? output,
            CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            return Task.FromResult(new AntivirusScanReport(
                target,
                volume.DriveRoot ?? @"E:\",
                mode,
                verdict,
                10,
                2,
                0,
                1024,
                TimeSpan.FromMilliseconds(50),
                findings,
                null,
                "Fake built-in scan complete."));
        }

        public Task<AntivirusRemediationResult> QuarantineFindingsAsync(
            UsbVolumeInfo volume,
            IReadOnlyList<AntivirusThreatFinding> items,
            IProgress<string>? output,
            CancellationToken ct) =>
            Task.FromResult(new AntivirusRemediationResult(items.Count, 0, 0, QuarantineRootDirectory, [], "Quarantined."));

        public Task<AntivirusRemediationResult> DeleteFindingsAsync(
            UsbVolumeInfo volume,
            IReadOnlyList<AntivirusThreatFinding> items,
            IProgress<string>? output,
            CancellationToken ct) =>
            Task.FromResult(new AntivirusRemediationResult(items.Count, 0, 0, null, [], "Deleted."));
    }
}
