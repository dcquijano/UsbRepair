using System.Security.Principal;
using UsbRepair.Core.Models;
using UsbRepair.Core.Safety;
using UsbRepair.Core.Services;
using UsbRepair.Tests.Fakes;

namespace UsbRepair.Tests.Integration;

/// <summary>
/// Custom xUnit Fact that skips cleanly when running without Administrator privileges
/// (VHDX creation, mounting, and Storage CIM repair require elevation; GitHub Actions windows-latest runs elevated).
/// </summary>
[AttributeUsage(AttributeTargets.Method)]
public sealed class ElevatedFactAttribute : FactAttribute
{
    public ElevatedFactAttribute()
    {
        if (!IsElevated())
        {
            Skip = "Requires Administrator privileges to create, mount, and repair a test VHDX.";
        }
    }

    private static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
}

/// <summary>
/// Hardware-free integration tests exercising the REAL <see cref="WmiDriveProvider"/>,
/// <see cref="WmiStorageOperations"/>, <see cref="UnhideService"/>, <see cref="RawDiskImager"/>,
/// <see cref="SafetyGuard"/>, and <see cref="RepairService"/> against a disposable temporary VHDX.
/// Never touches physical USB hardware.
/// </summary>
[Trait("Category", "Integration")]
public sealed class VhdxIntegrationTests
{
    [ElevatedFact]
    public async Task RealStoragePipeline_EndToEndAgainstTemporaryVhdx()
    {
        var workDir = Path.Combine(Path.GetTempPath(), $"UsbRepair_VhdxTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workDir);
        var vhdxPath = Path.Combine(workDir, "test-usb.vhdx");
        var imagePath = Path.Combine(workDir, "test-usb.img");
        var auditPath = Path.Combine(workDir, "audit.jsonl");

        var runner = new ProcessRunner();
        var log = new SyncProgress<string>();
        var mounted = false;

        try
        {
            // 1. Create and mount a disposable 64 MB VHDX (prefers Hyper-V New-VHD; falls back to built-in diskpart vdisk).
            await CreateAndMountVhdxAsync(runner, vhdxPath, sizeMb: 64, log);
            mounted = true;

            // 2. Discover the mounted VHDX via real WmiDriveProvider.
            var driveProvider = new WmiDriveProvider();
            var vhdxVolume = await WaitForVhdxVolumeAsync(driveProvider, vhdxPath);
            Assert.NotNull(vhdxVolume);
            Assert.Equal(DiskBusType.FileBackedVirtual, vhdxVolume.BusType);
            Assert.NotNull(vhdxVolume.DriveLetter);
            Assert.NotNull(vhdxVolume.VolumeGuid);

            // 3. Verify PRODUCTION SafetyGuard strictly REFUSES the virtual disk!
            var productionGuard = new SafetyGuard(new SafetyGuardOptions());
            Assert.False(productionGuard.EvaluateEligibility(vhdxVolume).IsSafe);

            // 4. Create a test-scoped SafetyGuard allowlisting ONLY this disposable VHDX UniqueId.
            var testGuard = new SafetyGuard(new SafetyGuardOptions
            {
                AllowedTestVirtualDiskUniqueIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    vhdxVolume.DiskUniqueId,
                },
            });

            using var auditLogger = new JsonLinesAuditLogger(auditPath);
            var service = new RepairService(
                driveProvider,
                new WmiStorageOperations(),
                runner,
                new DefenderMalwareScanner(runner),
                new UnhideService(),
                new RawDiskImager(),
                testGuard,
                auditLogger);

            // 5. Real Unhide test on mounted VHDX volume (skips $RECYCLE.BIN / SVI, unhides user file).
            var root = vhdxVolume.DriveRoot!;
            var hiddenUserFile = Path.Combine(root, "secret-doc.txt");
            await File.WriteAllTextAsync(hiddenUserFile, "important data");
            File.SetAttributes(hiddenUserFile, FileAttributes.Hidden | FileAttributes.System);

            var prep = await service.PrepareUnhideAsync(
                vhdxVolume.ToIdentity(),
                runMalwareScanFirst: false,
                log,
                CancellationToken.None);
            Assert.True(prep.Succeeded, prep.Message);
            Assert.Contains(prep.Value!.Plan.ItemsToUnhide, i => i.RelativePath == "secret-doc.txt");

            var unhideRes = await service.ApplyUnhideAsync(prep.Value.Plan, log, CancellationToken.None);
            Assert.True(unhideRes.Succeeded, unhideRes.Message);
            Assert.Equal((FileAttributes)0, File.GetAttributes(hiddenUserFile) & (FileAttributes.Hidden | FileAttributes.System));

            // 6. Real Storage CIM Repair (MSFT_Volume.Repair ScanAndFix) on the mounted VHDX NTFS volume!
            var repairRes = await service.RepairVolumeAsync(
                vhdxVolume.ToIdentity(),
                RepairMode.ScanAndFix,
                log,
                CancellationToken.None);
            Assert.True(repairRes.Succeeded, repairRes.Message);

            // 7. Real sector-by-sector raw imaging against the VHDX!
            var imgRes = await service.CreateDiskImageAsync(
                new DiskImageRequest(vhdxVolume.ToIdentity(), imagePath, ImageWholeDisk: true),
                log,
                percentProgress: null,
                CancellationToken.None);
            Assert.True(imgRes.Succeeded, imgRes.Message);
            Assert.Equal(vhdxVolume.DiskSizeBytes, (ulong)new FileInfo(imagePath).Length);

            // 8. Real Clear Read-Only test (set read-only via PowerShell, clear via RepairService)
            await runner.RunAsync(
                "powershell.exe",
                ["-NoProfile", "-Command", $"Set-Disk -Number {vhdxVolume.DiskNumber} -IsReadOnly $true"],
                log,
                CancellationToken.None);
            var clearRoRes = await service.ClearReadOnlyAttributeAsync(vhdxVolume.ToIdentity(), log, CancellationToken.None);
            Assert.True(clearRoRes.Succeeded, clearRoRes.Message);

            // 9. Mark volume dirty via fsutil to simulate real corruption, then verify Storage API repair clears it!
            await runner.RunAsync(
                "fsutil.exe",
                ["dirty", "set", vhdxVolume.DriveSelector!],
                log,
                CancellationToken.None);
            var dirtyRepairRes = await service.RepairVolumeAsync(
                vhdxVolume.ToIdentity(),
                RepairMode.OfflineScanAndFix,
                log,
                CancellationToken.None);
            Assert.True(dirtyRepairRes.Succeeded, dirtyRepairRes.Message);

            // 10. Real Storage CIM Format (MSFT_Volume.Format) reformatting VHDX to exFAT!
            var fmtRes = await service.FormatVolumeAsync(
                new FormatRequest(
                    vhdxVolume.ToIdentity(),
                    TargetFileSystem.ExFat,
                    "VHDX_EXFAT",
                    QuickFormat: true,
                    ConfirmationToken: vhdxVolume.DriveSelector!),
                log,
                CancellationToken.None);
            Assert.True(fmtRes.Succeeded, fmtRes.Message);

            // 11. Real WipeAndFormatDiskAsync (MSFT_Disk.Clear -> Initialize -> CreatePartition -> Format)!
            var freshBeforeWipe = await driveProvider.FindByIdentityAsync(vhdxVolume.ToIdentity());
            Assert.NotNull(freshBeforeWipe);
            var wipeRes = await service.WipeAndFormatDiskAsync(
                new WipeDiskRequest(
                    freshBeforeWipe.ToIdentity(),
                    TargetFileSystem.Ntfs,
                    "VHDX_WIPED",
                    UseGpt: false,
                    ConfirmationToken: $"WIPE DISK {freshBeforeWipe.DiskNumber}"),
                log,
                CancellationToken.None);
            Assert.True(wipeRes.Succeeded, wipeRes.Message);

            // 12. Verify audit log captured all operations!
            var auditText = await File.ReadAllTextAsync(auditPath);
            Assert.Contains("ApplyUnhide", auditText, StringComparison.Ordinal);
            Assert.Contains("Repair:ScanAndFix", auditText, StringComparison.Ordinal);
            Assert.Contains("CreateDiskImage", auditText, StringComparison.Ordinal);
            Assert.Contains("ClearReadOnly", auditText, StringComparison.Ordinal);
            Assert.Contains("FormatVolume", auditText, StringComparison.Ordinal);
            Assert.Contains("WipeDisk", auditText, StringComparison.Ordinal);
        }
        finally
        {
            if (mounted)
            {
                await DismountVhdxQuietlyAsync(runner, vhdxPath, log);
            }

            try
            {
                if (Directory.Exists(workDir))
                {
                    Directory.Delete(workDir, recursive: true);
                }
            }
            catch (IOException)
            {
            }
        }
    }

    private static async Task CreateAndMountVhdxAsync(
        ProcessRunner runner,
        string vhdxPath,
        int sizeMb,
        IProgress<string> log)
    {
        var escaped = vhdxPath.Replace("'", "''", StringComparison.Ordinal);
        var script =
            "$ErrorActionPreference = 'Stop'; " +
            $"$path = '{escaped}'; " +
            "if (Get-Command New-VHD -ErrorAction SilentlyContinue) { " +
            $"  New-VHD -Path $path -SizeBytes ({sizeMb}MB) -Dynamic | Out-Null; " +
            "  $disk = Mount-VHD -Path $path -PassThru | Get-Disk; " +
            "} else { " +
            $"  @(\"create vdisk file=`\"$path`\" maximum={sizeMb} type=expandable\", \"select vdisk file=`\"$path`\"\", \"attach vdisk\") | diskpart | Out-Null; " +
            "  Start-Sleep -Seconds 1; " +
            "  $disk = Get-Disk | Where-Object { $_.BusType -eq 'File Backed Virtual' -and $_.Location -eq $path } | Select-Object -First 1; " +
            "} " +
            "$disk | Initialize-Disk -PartitionStyle MBR -PassThru | " +
            "New-Partition -UseMaximumSize -AssignDriveLetter | " +
            "Format-Volume -FileSystem NTFS -NewFileSystemLabel 'VHDX_TEST' -Confirm:$false | Out-Null;";

        var exit = await runner.RunAsync(
            "powershell.exe",
            ["-NoProfile", "-NonInteractive", "-Command", script],
            log,
            CancellationToken.None);

        if (exit != 0)
        {
            throw new InvalidOperationException($"Failed to create/mount test VHDX (exit {exit}): {string.Join(Environment.NewLine, ((SyncProgress<string>)log).Items)}");
        }
    }

    private static async Task<UsbVolumeInfo?> WaitForVhdxVolumeAsync(WmiDriveProvider provider, string vhdxPath)
    {
        // Locate disk number from PowerShell Get-Disk Location match, then resolve via WmiDriveProvider.
        var escaped = vhdxPath.Replace("'", "''", StringComparison.Ordinal);
        var runner = new ProcessRunner();
        var lines = new SyncProgress<string>();
        await runner.RunAsync(
            "powershell.exe",
            ["-NoProfile", "-Command", $"(Get-Disk | Where-Object Location -eq '{escaped}' | Select-Object -First 1).Number"],
            lines,
            CancellationToken.None);

        uint? targetDiskNumber = null;
        foreach (var line in lines.Items)
        {
            if (uint.TryParse(line.Trim(), out var num))
            {
                targetDiskNumber = num;
                break;
            }
        }

        for (var i = 0; i < 15; i++)
        {
            var all = await provider.EnumerateAllDiskVolumesAsync();
            var candidate = all.FirstOrDefault(v =>
                v.BusType == DiskBusType.FileBackedVirtual &&
                (targetDiskNumber is null || v.DiskNumber == targetDiskNumber.Value) &&
                v.DriveLetter is not null &&
                !string.IsNullOrWhiteSpace(v.VolumeGuid));

            if (candidate is not null)
            {
                return candidate;
            }

            await Task.Delay(300);
        }

        return null;
    }

    private static async Task DismountVhdxQuietlyAsync(ProcessRunner runner, string vhdxPath, IProgress<string> log)
    {
        try
        {
            var escaped = vhdxPath.Replace("'", "''", StringComparison.Ordinal);
            var script =
                $"$path = '{escaped}'; " +
                "if (Get-Command Dismount-VHD -ErrorAction SilentlyContinue) { " +
                "  Dismount-VHD -Path $path -ErrorAction SilentlyContinue; " +
                "} else { " +
                "  @(\"select vdisk file=`\"$path`\"\", \"detach vdisk\") | diskpart | Out-Null; " +
                "}";
            await runner.RunAsync("powershell.exe", ["-NoProfile", "-Command", script], log, CancellationToken.None);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
        }
    }
}
