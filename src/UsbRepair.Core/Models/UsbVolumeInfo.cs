namespace UsbRepair.Core.Models;

/// <summary>
/// Full snapshot of a disk + optional partition/volume mapped from Windows Storage WMI/CIM.
/// </summary>
public sealed record UsbVolumeInfo
{
    public required uint DiskNumber { get; init; }
    public required string DiskUniqueId { get; init; }
    public string DiskObjectId { get; init; } = string.Empty;
    public required string FriendlyName { get; init; }
    public string Model { get; init; } = string.Empty;
    public string Manufacturer { get; init; } = string.Empty;
    public string SerialNumber { get; init; } = string.Empty;
    public required DiskBusType BusType { get; init; }
    public required ulong DiskSizeBytes { get; init; }
    public uint LogicalSectorSize { get; init; } = 512;
    public bool IsBootDisk { get; init; }
    public bool IsSystemDisk { get; init; }
    public bool BootFromDisk { get; init; }
    public bool IsReadOnly { get; init; }
    public bool IsOffline { get; init; }
    public string DiskHealthStatus { get; init; } = "Unknown";
    public string PartitionStyle { get; init; } = "Unknown";

    public uint? PartitionNumber { get; init; }
    public bool IsBootPartition { get; init; }
    public bool IsSystemPartition { get; init; }

    /// <summary>
    /// Volume GUID path such as <c>\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\</c>,
    /// or null if the disk is uninitialized/unpartitioned/RAW without a volume object.
    /// </summary>
    public string? VolumeGuid { get; init; }
    public string? VolumeObjectId { get; init; }
    public char? DriveLetter { get; init; }
    public string FileSystem { get; init; } = "RAW";
    public string FileSystemLabel { get; init; } = string.Empty;
    public ulong? VolumeSizeBytes { get; init; }
    public ulong? VolumeFreeBytes { get; init; }
    public string VolumeHealthStatus { get; init; } = "Unknown";
    public bool IsBitLockerLocked { get; init; }
    public string BitLockerStatus { get; init; } = "Unknown";

    public string? DriveSelector =>
        DriveLetter is { } letter ? $"{char.ToUpperInvariant(letter)}:" : null;

    public string? DriveRoot =>
        DriveLetter is { } letter ? $"{char.ToUpperInvariant(letter)}:\\" : null;

    public string EffectiveModel =>
        !string.IsNullOrWhiteSpace(Model) ? Model.Trim() : FriendlyName.Trim();

    public string EffectiveSerial =>
        !string.IsNullOrWhiteSpace(SerialNumber) ? SerialNumber.Trim() : "(unavailable)";

    public ulong EffectiveSizeBytes => VolumeSizeBytes is > 0 ? VolumeSizeBytes.Value : DiskSizeBytes;

    public DriveIdentity ToIdentity() => new(
        DiskNumber,
        DiskUniqueId,
        VolumeGuid,
        SerialNumber.Trim(),
        PartitionNumber,
        DriveLetter);

    public string FormatSummary()
    {
        var drive = DriveSelector ?? "(No Letter)";
        var label = string.IsNullOrWhiteSpace(FileSystemLabel) ? "(No Label)" : FileSystemLabel;
        return $"Disk {DiskNumber} | {drive} {label} | {EffectiveModel} | {FormatBytes(EffectiveSizeBytes)} | {FileSystem} | Bus: {BusType.ToDisplayName()} | Serial: {EffectiveSerial}";
    }

    public static string FormatBytes(ulong bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        double value = bytes;
        var idx = 0;
        while (value >= 1024.0 && idx < units.Length - 1)
        {
            value /= 1024.0;
            idx++;
        }

        return idx == 0 ? $"{bytes} B" : $"{value:F2} {units[idx]}";
    }
}
