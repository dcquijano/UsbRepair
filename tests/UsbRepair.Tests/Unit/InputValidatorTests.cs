using UsbRepair.Core.Models;
using UsbRepair.Core.Validation;

namespace UsbRepair.Tests.Unit;

public sealed class InputValidatorTests
{
    [Theory]
    [InlineData("e:", "E:")]
    [InlineData("Z:", "Z:")]
    [InlineData("  g: ", "G:")]
    public void ValidateDriveSelector_AcceptsStrictAzColon(string raw, string expected)
    {
        Assert.Equal(expected, InputValidator.ValidateDriveSelector(raw));
    }

    [Theory]
    [InlineData("")]
    [InlineData("E")]
    [InlineData(@"E:\")]
    [InlineData("E: && calc")]
    [InlineData("1:")]
    [InlineData(@"\\.\PhysicalDrive0")]
    [InlineData("EE:")]
    public void ValidateDriveSelector_RejectsInvalidAndInjectionInputs(string bad)
    {
        Assert.Throws<ArgumentException>(() => InputValidator.ValidateDriveSelector(bad));
    }

    [Fact]
    public void ValidateVolumeGuid_AcceptsCanonicalGuidAndRejectsFreeText()
    {
        const string valid = @"\\?\Volume{11111111-2222-3333-4444-555555555555}\";
        Assert.Equal(valid, InputValidator.ValidateVolumeGuid(valid));
        Assert.Throws<ArgumentException>(() => InputValidator.ValidateVolumeGuid(@"C:\Windows"));
        Assert.Throws<ArgumentException>(() => InputValidator.ValidateVolumeGuid(@"\\?\Volume{not-a-guid}\"));
    }

    [Fact]
    public void ValidateVolumeLabel_EnforcesFileSystemLimits()
    {
        Assert.Equal("USB_BACKUP", InputValidator.ValidateVolumeLabel("USB_BACKUP", TargetFileSystem.ExFat));
        Assert.Throws<ArgumentException>(() => InputValidator.ValidateVolumeLabel("WAY_TOO_LONG_LABEL", TargetFileSystem.Fat32));
        Assert.Throws<ArgumentException>(() => InputValidator.ValidateVolumeLabel("BAD*NAME", TargetFileSystem.ExFat));
        Assert.Equal("LONG_NTFS_VOLUME_LABEL_OK", InputValidator.ValidateVolumeLabel("LONG_NTFS_VOLUME_LABEL_OK", TargetFileSystem.Ntfs));
    }

    [Fact]
    public void ValidateImageDestinationPath_BlocksSavingImageOntoSourceDrive()
    {
        Assert.Throws<ArgumentException>(() =>
            InputValidator.ValidateImageDestinationPath(@"E:\backup.img", sourceDriveLetter: 'E'));

        Assert.Throws<ArgumentException>(() =>
            InputValidator.ValidateImageDestinationPath(@"\\?\E:\backup.img", sourceDriveLetter: 'E'));

        Assert.Throws<ArgumentException>(() =>
            InputValidator.ValidateImageDestinationPath(@"\\localhost\E$\backup.img", sourceDriveLetter: 'E'));

        Assert.Throws<ArgumentException>(() =>
            InputValidator.ValidateImageDestinationPath(@"\\127.0.0.1\E$\backup.img", sourceDriveLetter: 'E'));

        Assert.Throws<ArgumentException>(() =>
            InputValidator.ValidateImageDestinationPath(@"G:\backup.img", sourceDriveLetter: 'E', blockedDriveLetters: ['G']));

        Assert.Throws<ArgumentException>(() =>
            InputValidator.ValidateImageDestinationPath(@"relative\backup.img", sourceDriveLetter: 'E'));

        var ok = InputValidator.ValidateImageDestinationPath(@"D:\Backups\usb.img", sourceDriveLetter: 'E');
        Assert.Equal(@"D:\Backups\usb.img", ok);
    }
}
