using System.Text.Json;
using UsbRepair.Core.Models;
using UsbRepair.Core.Services;
using UsbRepair.Tests.Fakes;

namespace UsbRepair.Tests.Unit;

public sealed class DefenderAndAuditLoggerTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"UsbRepair_AuditTest_{Guid.NewGuid():N}");

    public DefenderAndAuditLoggerTests()
    {
        Directory.CreateDirectory(_tempDir);
    }

    [Theory]
    [InlineData(0, MalwareScanStatus.Clean)]
    [InlineData(2, MalwareScanStatus.ThreatsDetected)]
    [InlineData(5, MalwareScanStatus.Error)]
    public async Task DefenderMalwareScanner_InvokesMpCmdRunWithExpectedArgsAndMapsExitCodes(
        int exitCode,
        MalwareScanStatus expectedStatus)
    {
        var runner = new FakeProcessRunner { Handler = (_, _, _, _) => Task.FromResult(exitCode) };
        var scanner = new DefenderMalwareScanner(runner, () => @"C:\Program Files\Windows Defender\MpCmdRun.exe");
        var usb = TestVolumes.SafeUsbFlash(driveLetter: 'E');
        var log = new SyncProgress<string>();

        var result = await scanner.ScanVolumeAsync(usb, log, CancellationToken.None);

        Assert.Equal(expectedStatus, result.Status);
        Assert.Single(runner.Invocations);
        Assert.Equal(@"C:\Program Files\Windows Defender\MpCmdRun.exe", runner.Invocations[0].Exe);
        Assert.Equal(["-Scan", "-ScanType", "3", "-File", @"E:\"], runner.Invocations[0].Args);
    }

    [Fact]
    public async Task DefenderMalwareScanner_ReportsUnavailableWhenExecutableMissing()
    {
        var runner = new FakeProcessRunner();
        var scanner = new DefenderMalwareScanner(runner, () => null);
        var usb = TestVolumes.SafeUsbFlash(driveLetter: 'E');
        var log = new SyncProgress<string>();

        var result = await scanner.ScanVolumeAsync(usb, log, CancellationToken.None);

        Assert.Equal(MalwareScanStatus.ScannerUnavailable, result.Status);
        Assert.Empty(runner.Invocations);
    }

    [Fact]
    public async Task JsonLinesAuditLogger_AppendsValidJsonLinesConcurrently()
    {
        var logPath = Path.Combine(_tempDir, "audit.jsonl");
        using var logger = new JsonLinesAuditLogger(logPath);

        var tasks = Enumerable.Range(0, 10).Select(i => logger.RecordAsync(new AuditLogEntry(
            TimestampUtc: DateTimeOffset.UtcNow,
            Action: $"Action-{i}",
            DiskNumber: 2,
            DiskUniqueId: "USB-FLASH-UID-001",
            DiskSerial: "SN-USB-001",
            VolumeGuid: TestVolumes.UsbVolumeGuid,
            DriveLetter: "E:",
            CommandSummary: $"Cmd {i}",
            Outcome: "Succeeded")));

        await Task.WhenAll(tasks);

        var lines = await File.ReadAllLinesAsync(logPath);
        Assert.Equal(10, lines.Length);

        var deserialized = lines.Select(l => JsonSerializer.Deserialize<AuditLogEntry>(l)).ToList();
        Assert.All(deserialized, entry =>
        {
            Assert.NotNull(entry);
            Assert.Equal("SN-USB-001", entry!.DiskSerial);
            Assert.Equal("Succeeded", entry.Outcome);
        });
    }

    [Fact]
    public async Task JsonLinesAuditLogger_RotatesWhenExceedingMaxLogBytes()
    {
        var logPath = Path.Combine(_tempDir, "rotate.jsonl");
        using var logger = new JsonLinesAuditLogger(logPath, maxLogBytes: 1024, maxArchiveFiles: 2);

        for (var i = 0; i < 12; i++)
        {
            await logger.RecordAsync(new AuditLogEntry(
                TimestampUtc: DateTimeOffset.UtcNow,
                Action: $"Action-{i}",
                DiskNumber: 2,
                DiskUniqueId: "USB-FLASH-UID-001",
                DiskSerial: "SN-USB-001",
                VolumeGuid: TestVolumes.UsbVolumeGuid,
                DriveLetter: "E:",
                CommandSummary: new string('X', 150),
                Outcome: "Succeeded"));
        }

        var archives = Directory.GetFiles(_tempDir, "rotate-*.jsonl");
        Assert.NotEmpty(archives);
        Assert.True(archives.Length <= 2);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch (IOException)
        {
        }
    }
}
