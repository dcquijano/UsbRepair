using UsbRepair.Core.Models;
using UsbRepair.Core.Safety;
using UsbRepair.Tests.Fakes;

namespace UsbRepair.Tests.Unit;

public sealed class SafetyGuardTests
{
    private readonly SafetyGuard _guard = new(new SafetyGuardOptions { SystemDriveSelector = "C:" });

    [Fact]
    public void EvaluateEligibility_AllowsUsbFlashAndUsbSsd()
    {
        Assert.True(_guard.EvaluateEligibility(TestVolumes.SafeUsbFlash()).IsSafe);
        Assert.True(_guard.EvaluateEligibility(TestVolumes.SafeUsbSsd()).IsSafe);
    }

    [Fact]
    public void EvaluateEligibility_RefusesBootAndSystemDisks()
    {
        var result = _guard.EvaluateEligibility(TestVolumes.SystemNvmeDisk());
        Assert.False(result.IsSafe);
        Assert.Contains(result.Reasons, r => r.Contains("boot disk", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.Reasons, r => r.Contains("system disk", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void EvaluateEligibility_RefusesUsbDiskIfMarkedAsBootOrSystem()
    {
        var usbBoot = TestVolumes.SafeUsbFlash() with { IsBootDisk = true };
        var usbSystem = TestVolumes.SafeUsbFlash() with { IsSystemDisk = true };
        var usbSystemPart = TestVolumes.SafeUsbFlash() with { IsSystemPartition = true };
        var usbOnSystemDrive = TestVolumes.SafeUsbFlash(driveLetter: 'C');

        Assert.False(_guard.EvaluateEligibility(usbBoot).IsSafe);
        Assert.False(_guard.EvaluateEligibility(usbSystem).IsSafe);
        Assert.False(_guard.EvaluateEligibility(usbSystemPart).IsSafe);
        Assert.False(_guard.EvaluateEligibility(usbOnSystemDrive).IsSafe);
    }

    [Theory]
    [InlineData(DiskBusType.Sata)]
    [InlineData(DiskBusType.Nvme)]
    [InlineData(DiskBusType.Scsi)]
    [InlineData(DiskBusType.Spaces)]
    [InlineData(DiskBusType.FileBackedVirtual)]
    [InlineData(DiskBusType.Unknown)]
    public void EvaluateEligibility_RefusesNonUsbBusTypesByDefault(DiskBusType busType)
    {
        var disk = TestVolumes.SafeUsbFlash() with { BusType = busType };
        var res = _guard.EvaluateEligibility(disk);
        Assert.False(res.IsSafe);
        Assert.Contains(res.Reasons, r => r.Contains("only USB disks", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void EvaluateEligibility_AllowsExplicitlyAllowlistedTestVhdxOnly()
    {
        var vhdx = TestVolumes.VirtualVhdxDisk("VHDX-ALLOWED-1");
        var otherVhdx = TestVolumes.VirtualVhdxDisk("VHDX-OTHER-2");

        var testGuard = new SafetyGuard(new SafetyGuardOptions
        {
            SystemDriveSelector = "C:",
            AllowedTestVirtualDiskUniqueIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "VHDX-ALLOWED-1" },
        });

        Assert.True(testGuard.EvaluateEligibility(vhdx).IsSafe);
        Assert.False(testGuard.EvaluateEligibility(otherVhdx).IsSafe);
    }

    [Fact]
    public void EvaluateEligibility_RefusesReadOnlyDiskWhenWritableRequired()
    {
        var readOnlyUsb = TestVolumes.SafeUsbFlash() with { IsReadOnly = true };

        Assert.True(_guard.EvaluateEligibility(readOnlyUsb, requireWritable: false).IsSafe);
        Assert.False(_guard.EvaluateEligibility(readOnlyUsb, requireWritable: true).IsSafe);
    }

    [Fact]
    public void VerifyBeforeDestructiveAction_DetectsDriveLetterShift()
    {
        var original = TestVolumes.SafeUsbFlash(driveLetter: 'E');
        var shifted = original with { DriveLetter = 'F' };

        var res = _guard.VerifyBeforeDestructiveAction(original.ToIdentity(), shifted, requireWritable: true);
        Assert.False(res.IsSafe);
        Assert.Contains(res.Reasons, r => r.Contains("Drive letter shifted", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void VerifyBeforeDestructiveAction_DetectsSerialAndVolumeGuidMismatch()
    {
        var original = TestVolumes.SafeUsbFlash();
        var differentDevice = original with
        {
            SerialNumber = "SN-DIFFERENT",
            VolumeGuid = @"\\?\Volume{99999999-9999-9999-9999-999999999999}\",
        };

        var res = _guard.VerifyBeforeDestructiveAction(original.ToIdentity(), differentDevice);
        Assert.False(res.IsSafe);
        Assert.Contains(res.Reasons, r => r.Contains("serial number changed", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(res.Reasons, r => r.Contains("Volume GUID changed", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("E", true)]
    [InlineData("e:", true)]
    [InlineData("  E:  ", true)]
    [InlineData("F:", false)]
    [InlineData("", false)]
    [InlineData("YES", false)]
    public void ValidateFormatConfirmation_RequiresMatchingDriveLetter(string input, bool expectedSafe)
    {
        var usb = TestVolumes.SafeUsbFlash(driveLetter: 'E');
        Assert.Equal(expectedSafe, SafetyGuard.ValidateFormatConfirmation(usb, input).IsSafe);
    }

    [Fact]
    public void ValidateWipeConfirmation_RequiresExactWipeDiskToken()
    {
        var usb = TestVolumes.SafeUsbFlash();
        Assert.True(SafetyGuard.ValidateWipeConfirmation(usb, "WIPE DISK 2").IsSafe);
        Assert.True(SafetyGuard.ValidateWipeConfirmation(usb, "wipe disk 2").IsSafe);
        Assert.False(SafetyGuard.ValidateWipeConfirmation(usb, "E:").IsSafe);
        Assert.False(SafetyGuard.ValidateWipeConfirmation(usb, "WIPE DISK 0").IsSafe);
    }

    [Fact]
    public void ValidateFileSystemForSize_SteersLargeDrivesAwayFromFat32()
    {
        var largeUsb = TestVolumes.SafeUsbSsd(sizeBytes: 64UL * 1024 * 1024 * 1024);
        var smallUsb = TestVolumes.SafeUsbFlash(sizeBytes: 16UL * 1024 * 1024 * 1024);

        Assert.False(SafetyGuard.ValidateFileSystemForSize(largeUsb, TargetFileSystem.Fat32).IsSafe);
        Assert.True(SafetyGuard.ValidateFileSystemForSize(largeUsb, TargetFileSystem.ExFat).IsSafe);
        Assert.True(SafetyGuard.ValidateFileSystemForSize(largeUsb, TargetFileSystem.Ntfs).IsSafe);
        Assert.True(SafetyGuard.ValidateFileSystemForSize(smallUsb, TargetFileSystem.Fat32).IsSafe);
    }

    [Fact]
    public void VerifyBeforeDestructiveAction_BlocksBitLockerLockedVolumeWhenRequested()
    {
        var lockedUsb = TestVolumes.SafeUsbFlash() with { IsBitLockerLocked = true, BitLockerStatus = "BitLocker Locked" };

        var blocked = _guard.VerifyBeforeDestructiveAction(lockedUsb.ToIdentity(), lockedUsb, blockIfBitLockerLocked: true);
        Assert.False(blocked.IsSafe);
        Assert.Contains(blocked.Reasons, r => r.Contains("BitLocker", StringComparison.OrdinalIgnoreCase));

        var allowedForImageOrWipe = _guard.VerifyBeforeDestructiveAction(lockedUsb.ToIdentity(), lockedUsb, requireWritable: false, blockIfBitLockerLocked: false);
        Assert.True(allowedForImageOrWipe.IsSafe);
    }

    [Fact]
    public void VerifyBeforeDestructiveAction_DetectsPartitionNumberMismatchWhenVolumeGuidMissing()
    {
        var original = TestVolumes.SafeUsbFlash(driveLetter: null) with { VolumeGuid = null, PartitionNumber = 2 };
        var shiftedPartition = original with { PartitionNumber = 1 };

        var res = _guard.VerifyBeforeDestructiveAction(original.ToIdentity(), shiftedPartition, requireWritable: false);
        Assert.False(res.IsSafe);
        Assert.Contains(res.Reasons, r => r.Contains("Partition number changed", StringComparison.OrdinalIgnoreCase));
    }
}
