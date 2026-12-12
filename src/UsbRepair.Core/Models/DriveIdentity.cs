namespace UsbRepair.Core.Models;

/// <summary>
/// Stable hardware/volume identity used instead of ephemeral drive letters.
/// Re-verified immediately before every destructive operation.
/// </summary>
public sealed record DriveIdentity(
    uint DiskNumber,
    string DiskUniqueId,
    string? VolumeGuid,
    string SerialNumber,
    uint? PartitionNumber,
    char? ObservedDriveLetter)
{
    /// <summary>
    /// Normalized drive selector like <c>E:</c>, or null if no drive letter is assigned.
    /// </summary>
    public string? ObservedDriveSelector =>
        ObservedDriveLetter is { } letter ? $"{char.ToUpperInvariant(letter)}:" : null;

    /// <summary>
    /// Normalized root path like <c>E:\</c>, or null if no drive letter is assigned.
    /// </summary>
    public string? ObservedDriveRoot =>
        ObservedDriveLetter is { } letter ? $"{char.ToUpperInvariant(letter)}:\\" : null;

    /// <summary>
    /// Win32 raw physical disk path (<c>\\.\PhysicalDriveN</c>).
    /// </summary>
    public string PhysicalDrivePath => $@"\\.\PhysicalDrive{DiskNumber}";
}
