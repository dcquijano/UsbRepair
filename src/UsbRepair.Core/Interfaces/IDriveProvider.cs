using UsbRepair.Core.Models;

namespace UsbRepair.Core.Interfaces;

/// <summary>
/// Enumerates disks, partitions, and volumes via the OS storage subsystem.
/// </summary>
public interface IDriveProvider
{
    /// <summary>
    /// Returns all currently attached disk/volume entries (including non-USB and system disks
    /// so <see cref="Safety.SafetyGuard"/> can filter them consistently in one place).
    /// </summary>
    Task<IReadOnlyList<UsbVolumeInfo>> EnumerateAllDiskVolumesAsync(CancellationToken ct = default);

    /// <summary>
    /// Re-queries the live storage subsystem and locates the entry matching <paramref name="identity"/>
    /// by stable disk unique ID / volume GUID rather than drive letter alone.
    /// </summary>
    Task<UsbVolumeInfo?> FindByIdentityAsync(DriveIdentity identity, CancellationToken ct = default);
}
