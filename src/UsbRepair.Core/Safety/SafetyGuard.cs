using UsbRepair.Core.Models;
using UsbRepair.Core.Validation;

namespace UsbRepair.Core.Safety;

/// <summary>
/// Centralized safety policy ("is this safe to touch?").
/// Called twice for every destructive operation:
/// 1) When enumerating/listing candidate volumes;
/// 2) Immediately before executing any destructive or modifying step, against a freshly re-queried snapshot.
/// </summary>
public sealed class SafetyGuard
{
    /// <summary>32 GiB practical limit where FAT32 should steer users to exFAT.</summary>
    public const ulong Fat32MaxRecommendedBytes = 32UL * 1024UL * 1024UL * 1024UL;

    private readonly SafetyGuardOptions _options;

    public SafetyGuard(SafetyGuardOptions? options = null)
    {
        _options = options ?? new SafetyGuardOptions();
    }

    /// <summary>
    /// Checks whether a disk/volume is eligible to be listed and operated on by USB Repair.
    /// </summary>
    public SafetyCheckResult EvaluateEligibility(UsbVolumeInfo? volume, bool requireWritable = false)
    {
        if (volume is null)
        {
            return SafetyCheckResult.Unsafe("Target volume was not found (it may have been disconnected).");
        }

        var reasons = new List<string>();

        if (volume.IsBootDisk || volume.BootFromDisk)
        {
            reasons.Add($"Disk {volume.DiskNumber} is marked as a boot disk.");
        }

        if (volume.IsSystemDisk)
        {
            reasons.Add($"Disk {volume.DiskNumber} is marked as a system disk.");
        }

        if (volume.IsBootPartition)
        {
            reasons.Add($"Partition {volume.PartitionNumber} on disk {volume.DiskNumber} is a boot partition.");
        }

        if (volume.IsSystemPartition)
        {
            reasons.Add($"Partition {volume.PartitionNumber} on disk {volume.DiskNumber} is a system partition.");
        }

        if (volume.DriveSelector is not null &&
            string.Equals(volume.DriveSelector, _options.SystemDriveSelector, StringComparison.OrdinalIgnoreCase))
        {
            reasons.Add($"Volume {volume.DriveSelector} matches the Windows system drive ({_options.SystemDriveSelector}).");
        }

        if (!IsAllowedBusType(volume))
        {
            reasons.Add(
                $"Disk {volume.DiskNumber} uses bus type '{volume.BusType.ToDisplayName()}' (only USB disks are permitted).");
        }

        if (string.IsNullOrWhiteSpace(volume.DiskUniqueId))
        {
            reasons.Add($"Disk {volume.DiskNumber} does not report a stable DiskUniqueId.");
        }

        if (requireWritable)
        {
            if (volume.IsReadOnly)
            {
                reasons.Add($"Disk {volume.DiskNumber} is write-protected / read-only.");
            }

            if (volume.IsOffline)
            {
                reasons.Add($"Disk {volume.DiskNumber} is currently offline.");
            }
        }

        return reasons.Count == 0
            ? SafetyCheckResult.Safe()
            : SafetyCheckResult.Unsafe(reasons);
    }

    /// <summary>
    /// Re-verifies right before a destructive step that the live re-queried volume is still safe
    /// AND matches the exact hardware/volume identity originally selected by the user.
    /// Prevents formatting/modifying the wrong volume if drive letters shifted.
    /// </summary>
    public SafetyCheckResult VerifyBeforeDestructiveAction(
        DriveIdentity expectedIdentity,
        UsbVolumeInfo? liveVolume,
        bool requireWritable = true,
        bool requireVolumeGuid = false,
        bool requireDriveLetter = false,
        bool blockIfBitLockerLocked = false)
    {
        ArgumentNullException.ThrowIfNull(expectedIdentity);

        var baseCheck = EvaluateEligibility(liveVolume, requireWritable);
        if (!baseCheck.IsSafe || liveVolume is null)
        {
            return baseCheck;
        }

        var reasons = new List<string>();

        if (blockIfBitLockerLocked && liveVolume.IsBitLockerLocked)
        {
            reasons.Add(
                $"Volume {liveVolume.DriveSelector ?? liveVolume.VolumeGuid ?? $"Disk {liveVolume.DiskNumber}"} is locked by BitLocker. Unlock it in Windows before running this operation.");
        }

        if (liveVolume.DiskNumber != expectedIdentity.DiskNumber)
        {
            reasons.Add(
                $"Disk number changed from {expectedIdentity.DiskNumber} to {liveVolume.DiskNumber}. Refresh and re-select.");
        }

        if (!string.Equals(liveVolume.DiskUniqueId, expectedIdentity.DiskUniqueId, StringComparison.OrdinalIgnoreCase))
        {
            reasons.Add("Disk UniqueId no longer matches the originally selected device.");
        }

        if (!string.IsNullOrWhiteSpace(expectedIdentity.SerialNumber) &&
            !string.Equals(liveVolume.SerialNumber.Trim(), expectedIdentity.SerialNumber.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            reasons.Add(
                $"Disk serial number changed ('{expectedIdentity.SerialNumber}' -> '{liveVolume.SerialNumber.Trim()}').");
        }

        if (!string.IsNullOrWhiteSpace(expectedIdentity.VolumeGuid) &&
            !string.Equals(liveVolume.VolumeGuid, expectedIdentity.VolumeGuid, StringComparison.OrdinalIgnoreCase))
        {
            reasons.Add(
                $"Volume GUID changed ('{expectedIdentity.VolumeGuid}' -> '{liveVolume.VolumeGuid ?? "(none)"}').");
        }

        if (expectedIdentity.PartitionNumber is { } expectedPartition &&
            liveVolume.PartitionNumber != expectedPartition &&
            string.IsNullOrWhiteSpace(expectedIdentity.VolumeGuid))
        {
            reasons.Add(
                $"Partition number changed from {expectedPartition} to {liveVolume.PartitionNumber?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "(none)"}. Refresh and re-select.");
        }

        if (expectedIdentity.ObservedDriveLetter is { } expectedLetter &&
            liveVolume.DriveLetter is { } liveLetter &&
            char.ToUpperInvariant(expectedLetter) != char.ToUpperInvariant(liveLetter))
        {
            reasons.Add(
                $"Drive letter shifted from {char.ToUpperInvariant(expectedLetter)}: to {char.ToUpperInvariant(liveLetter)}: between selection and execution. Refresh and confirm again.");
        }

        if (requireVolumeGuid && !InputValidator.IsValidVolumeGuid(liveVolume.VolumeGuid))
        {
            reasons.Add("Target does not have a valid Volume GUID.");
        }

        if (requireDriveLetter)
        {
            if (liveVolume.DriveLetter is null)
            {
                reasons.Add("Target volume does not currently have an assigned drive letter.");
            }
            else
            {
                try
                {
                    _ = InputValidator.ValidateDriveLetter(liveVolume.DriveLetter);
                }
                catch (ArgumentException ex)
                {
                    reasons.Add(ex.Message);
                }
            }
        }

        return reasons.Count == 0
            ? SafetyCheckResult.Safe()
            : SafetyCheckResult.Unsafe(reasons);
    }

    /// <summary>
    /// Validates the user's explicit typed confirmation before formatting a volume.
    /// Requires typing the drive letter (e.g., <c>E</c> or <c>E:</c>), or <c>DISK N</c> when unmounted.
    /// </summary>
    public static SafetyCheckResult ValidateFormatConfirmation(UsbVolumeInfo volume, string? confirmationToken)
    {
        ArgumentNullException.ThrowIfNull(volume);

        if (string.IsNullOrWhiteSpace(confirmationToken))
        {
            return SafetyCheckResult.Unsafe("Format confirmation is required.");
        }

        var token = confirmationToken.Trim().ToUpperInvariant();
        if (volume.DriveLetter is { } letter)
        {
            var upper = char.ToUpperInvariant(letter);
            if (token == $"{upper}" || token == $"{upper}:")
            {
                return SafetyCheckResult.Safe();
            }

            return SafetyCheckResult.Unsafe(
                $"Confirmation mismatch. Type '{upper}' or '{upper}:' to confirm formatting {volume.EffectiveModel}.");
        }

        var expectedDiskToken = $"DISK {volume.DiskNumber}";
        return token == expectedDiskToken
            ? SafetyCheckResult.Safe()
            : SafetyCheckResult.Unsafe($"Confirmation mismatch. Type '{expectedDiskToken}' to confirm.");
    }

    /// <summary>
    /// Validates the user's explicit typed confirmation before clearing/wiping an entire physical disk.
    /// Requires typing <c>WIPE DISK N</c>.
    /// </summary>
    public static SafetyCheckResult ValidateWipeConfirmation(UsbVolumeInfo volume, string? confirmationToken)
    {
        ArgumentNullException.ThrowIfNull(volume);

        var expected = $"WIPE DISK {volume.DiskNumber}";
        if (string.Equals(confirmationToken?.Trim(), expected, StringComparison.OrdinalIgnoreCase))
        {
            return SafetyCheckResult.Safe();
        }

        return SafetyCheckResult.Unsafe(
            $"Confirmation mismatch. Type '{expected}' to confirm wiping disk {volume.DiskNumber}.");
    }

    /// <summary>
    /// Enforces the 32 GiB FAT32 steering rule (steers large USB drives to exFAT).
    /// </summary>
    public static SafetyCheckResult ValidateFileSystemForSize(
        UsbVolumeInfo volume,
        TargetFileSystem fileSystem,
        bool allowOverride = false)
    {
        ArgumentNullException.ThrowIfNull(volume);

        if (fileSystem == TargetFileSystem.Fat32 &&
            volume.EffectiveSizeBytes > Fat32MaxRecommendedBytes &&
            !allowOverride)
        {
            return SafetyCheckResult.Unsafe(
                $"Volume is {UsbVolumeInfo.FormatBytes(volume.EffectiveSizeBytes)}, which exceeds Windows' 32 GB FAT32 formatting limit. Choose exFAT (recommended for large USB drives) or NTFS instead.");
        }

        return SafetyCheckResult.Safe();
    }

    private bool IsAllowedBusType(UsbVolumeInfo volume)
    {
        if (volume.BusType == DiskBusType.Usb)
        {
            return true;
        }

        if (volume.BusType == DiskBusType.FileBackedVirtual &&
            !string.IsNullOrWhiteSpace(volume.DiskUniqueId) &&
            _options.AllowedTestVirtualDiskUniqueIds.Contains(volume.DiskUniqueId))
        {
            return true;
        }

        return false;
    }
}
