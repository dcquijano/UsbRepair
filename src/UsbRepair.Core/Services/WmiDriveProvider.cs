using System.Management;
using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;

namespace UsbRepair.Core.Services;

/// <summary>
/// Queries Windows Storage WMI (<c>root\Microsoft\Windows\Storage</c>) to map
/// <c>MSFT_Disk</c> -> <c>MSFT_Partition</c> -> <c>MSFT_Volume</c>.
/// Detects USB drives by <c>BusType = 7</c> (including USB SSDs/HDDs that report as Fixed in DriveInfo).
/// </summary>
public sealed class WmiDriveProvider : IDriveProvider
{
    public const string StorageNamespace = @"\\.\root\Microsoft\Windows\Storage";
    public const string BitLockerNamespace = @"\\.\root\CIMV2\Security\MicrosoftVolumeEncryption";

    public Task<IReadOnlyList<UsbVolumeInfo>> EnumerateAllDiskVolumesAsync(CancellationToken ct = default)
    {
        return Task.Run<IReadOnlyList<UsbVolumeInfo>>(() => EnumerateSync(ct), ct);
    }

    public async Task<UsbVolumeInfo?> FindByIdentityAsync(DriveIdentity identity, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(identity);

        var all = await EnumerateAllDiskVolumesAsync(ct).ConfigureAwait(false);

        // 1. Strictest match: DiskUniqueId + VolumeGuid
        if (!string.IsNullOrWhiteSpace(identity.VolumeGuid))
        {
            var byGuid = all.FirstOrDefault(v =>
                string.Equals(v.DiskUniqueId, identity.DiskUniqueId, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(v.VolumeGuid, identity.VolumeGuid, StringComparison.OrdinalIgnoreCase));

            if (byGuid is not null)
            {
                return byGuid;
            }
        }

        // 2. Match by DiskUniqueId + PartitionNumber (covers RAW/unformatted partitions)
        if (identity.PartitionNumber is not null)
        {
            var byPartition = all.FirstOrDefault(v =>
                string.Equals(v.DiskUniqueId, identity.DiskUniqueId, StringComparison.OrdinalIgnoreCase) &&
                v.PartitionNumber == identity.PartitionNumber);

            if (byPartition is not null)
            {
                return byPartition;
            }
        }

        // 3. Match unpartitioned / RAW disk by DiskUniqueId (and disk number if available)
        return all.FirstOrDefault(v =>
            string.Equals(v.DiskUniqueId, identity.DiskUniqueId, StringComparison.OrdinalIgnoreCase) &&
            v.DiskNumber == identity.DiskNumber);
    }

    private static List<UsbVolumeInfo> EnumerateSync(CancellationToken ct)
    {
        var results = new List<UsbVolumeInfo>();

        var scope = new ManagementScope(StorageNamespace);
        scope.Connect();

        var bitLockerMap = QueryBitLockerStatusBestEffort(ct);

        using var diskSearcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM MSFT_Disk"));
        using var diskCollection = diskSearcher.Get();

        foreach (var diskBase in diskCollection)
        {
            ct.ThrowIfCancellationRequested();

            using var disk = diskBase as ManagementObject;
            if (disk is null)
            {
                continue;
            }

            var diskNumber = GetUInt32(disk, "Number");
            var diskUniqueId = GetString(disk, "UniqueId");
            var diskObjectId = GetString(disk, "ObjectId");
            var friendlyName = GetString(disk, "FriendlyName");
            var model = GetString(disk, "Model");
            var manufacturer = GetString(disk, "Manufacturer");
            var serialNumber = GetString(disk, "SerialNumber");
            if (string.IsNullOrWhiteSpace(serialNumber))
            {
                serialNumber = GetString(disk, "AdapterSerialNumber");
            }

            var busType = (DiskBusType)GetUInt16(disk, "BusType");
            var diskSize = GetUInt64(disk, "Size");
            var logicalSectorSize = GetUInt32(disk, "LogicalSectorSize", fallback: 512);
            var isBootDisk = GetBool(disk, "IsBoot");
            var isSystemDisk = GetBool(disk, "IsSystem");
            var bootFromDisk = GetBool(disk, "BootFromDisk");
            var isReadOnly = GetBool(disk, "IsReadOnly");
            var isOffline = GetBool(disk, "IsOffline");
            var diskHealth = MapHealthStatus(GetUInt16(disk, "HealthStatus"));
            var partitionStyle = MapPartitionStyle(GetUInt16(disk, "PartitionStyle"));

            var partitionSnapshots = ReadPartitionsForDisk(disk, ct);

            // Propagate any boot/system partition flag up to disk level so wiping a disk that hosts
            // an EFI System Partition on another partition is always blocked by SafetyGuard.
            var diskHasBootPartition = partitionSnapshots.Any(p => p.IsBoot);
            var diskHasSystemPartition = partitionSnapshots.Any(p => p.IsSystem);

            if (partitionSnapshots.Count == 0)
            {
                results.Add(new UsbVolumeInfo
                {
                    DiskNumber = diskNumber,
                    DiskUniqueId = diskUniqueId,
                    DiskObjectId = diskObjectId,
                    FriendlyName = string.IsNullOrWhiteSpace(friendlyName) ? $"Disk {diskNumber}" : friendlyName,
                    Model = model,
                    Manufacturer = manufacturer,
                    SerialNumber = serialNumber,
                    BusType = busType,
                    DiskSizeBytes = diskSize,
                    LogicalSectorSize = logicalSectorSize == 0 ? 512u : logicalSectorSize,
                    IsBootDisk = isBootDisk || diskHasBootPartition,
                    IsSystemDisk = isSystemDisk || diskHasSystemPartition,
                    BootFromDisk = bootFromDisk,
                    IsReadOnly = isReadOnly,
                    IsOffline = isOffline,
                    DiskHealthStatus = diskHealth,
                    PartitionStyle = partitionStyle,
                    FileSystem = "Unallocated",
                });
                continue;
            }

            foreach (var part in partitionSnapshots)
            {
                if (part.Volumes.Count == 0)
                {
                    results.Add(new UsbVolumeInfo
                    {
                        DiskNumber = diskNumber,
                        DiskUniqueId = diskUniqueId,
                        DiskObjectId = diskObjectId,
                        FriendlyName = string.IsNullOrWhiteSpace(friendlyName) ? $"Disk {diskNumber}" : friendlyName,
                        Model = model,
                        Manufacturer = manufacturer,
                        SerialNumber = serialNumber,
                        BusType = busType,
                        DiskSizeBytes = diskSize,
                        LogicalSectorSize = logicalSectorSize == 0 ? 512u : logicalSectorSize,
                        IsBootDisk = isBootDisk || diskHasBootPartition,
                        IsSystemDisk = isSystemDisk || diskHasSystemPartition,
                        BootFromDisk = bootFromDisk,
                        IsReadOnly = isReadOnly || part.IsReadOnly,
                        IsOffline = isOffline,
                        DiskHealthStatus = diskHealth,
                        PartitionStyle = partitionStyle,
                        PartitionNumber = part.PartitionNumber,
                        IsBootPartition = part.IsBoot,
                        IsSystemPartition = part.IsSystem,
                        DriveLetter = part.DriveLetter,
                        FileSystem = "RAW",
                        VolumeSizeBytes = part.Size > 0 ? part.Size : null,
                    });
                    continue;
                }

                foreach (var vol in part.Volumes)
                {
                    var effectiveLetter = vol.DriveLetter ?? part.DriveLetter;
                    var (isBlLocked, blStatus) = ResolveBitLockerInfo(bitLockerMap, vol.UniqueId, effectiveLetter);

                    results.Add(new UsbVolumeInfo
                    {
                        DiskNumber = diskNumber,
                        DiskUniqueId = diskUniqueId,
                        DiskObjectId = diskObjectId,
                        FriendlyName = string.IsNullOrWhiteSpace(friendlyName) ? $"Disk {diskNumber}" : friendlyName,
                        Model = model,
                        Manufacturer = manufacturer,
                        SerialNumber = serialNumber,
                        BusType = busType,
                        DiskSizeBytes = diskSize,
                        LogicalSectorSize = logicalSectorSize == 0 ? 512u : logicalSectorSize,
                        IsBootDisk = isBootDisk || diskHasBootPartition,
                        IsSystemDisk = isSystemDisk || diskHasSystemPartition,
                        BootFromDisk = bootFromDisk,
                        IsReadOnly = isReadOnly || part.IsReadOnly,
                        IsOffline = isOffline,
                        DiskHealthStatus = diskHealth,
                        PartitionStyle = partitionStyle,
                        PartitionNumber = part.PartitionNumber,
                        IsBootPartition = part.IsBoot,
                        IsSystemPartition = part.IsSystem,
                        VolumeGuid = string.IsNullOrWhiteSpace(vol.UniqueId) ? null : vol.UniqueId,
                        VolumeObjectId = string.IsNullOrWhiteSpace(vol.ObjectId) ? null : vol.ObjectId,
                        DriveLetter = effectiveLetter,
                        FileSystem = string.IsNullOrWhiteSpace(vol.FileSystem) ? "RAW" : vol.FileSystem,
                        FileSystemLabel = vol.FileSystemLabel,
                        VolumeSizeBytes = vol.Size > 0 ? vol.Size : (part.Size > 0 ? part.Size : null),
                        VolumeFreeBytes = vol.SizeRemaining,
                        VolumeHealthStatus = vol.HealthStatus,
                        IsBitLockerLocked = isBlLocked,
                        BitLockerStatus = blStatus,
                    });
                }
            }
        }

        return results
            .OrderBy(v => v.DiskNumber)
            .ThenBy(v => v.PartitionNumber ?? 0)
            .ThenBy(v => v.DriveLetter ?? 'Z')
            .ToList();
    }

    private static List<PartitionSnapshot> ReadPartitionsForDisk(ManagementObject disk, CancellationToken ct)
    {
        var list = new List<PartitionSnapshot>();

        try
        {
            using var relatedPartitions = disk.GetRelated("MSFT_Partition");
            foreach (var partBase in relatedPartitions)
            {
                ct.ThrowIfCancellationRequested();

                using var part = partBase as ManagementObject;
                if (part is null)
                {
                    continue;
                }

                var volumes = ReadVolumesForPartition(part, ct);
                list.Add(new PartitionSnapshot(
                    PartitionNumber: GetUInt32(part, "PartitionNumber"),
                    DriveLetter: GetDriveLetter(part, "DriveLetter"),
                    IsBoot: GetBool(part, "IsBoot"),
                    IsSystem: GetBool(part, "IsSystem"),
                    IsReadOnly: GetBool(part, "IsReadOnly"),
                    Size: GetUInt64(part, "Size"),
                    Volumes: volumes));
            }
        }
        catch (ManagementException)
        {
            // Disk may be offline/uninitialized with no associated partition objects.
        }

        return list;
    }

    private static List<VolumeSnapshot> ReadVolumesForPartition(ManagementObject partition, CancellationToken ct)
    {
        var list = new List<VolumeSnapshot>();

        try
        {
            using var relatedVolumes = partition.GetRelated("MSFT_Volume");
            foreach (var volBase in relatedVolumes)
            {
                ct.ThrowIfCancellationRequested();

                using var vol = volBase as ManagementObject;
                if (vol is null)
                {
                    continue;
                }

                list.Add(new VolumeSnapshot(
                    UniqueId: GetString(vol, "UniqueId"),
                    ObjectId: GetString(vol, "ObjectId"),
                    DriveLetter: GetDriveLetter(vol, "DriveLetter"),
                    FileSystem: GetString(vol, "FileSystem"),
                    FileSystemLabel: GetString(vol, "FileSystemLabel"),
                    Size: GetUInt64(vol, "Size"),
                    SizeRemaining: GetNullableUInt64(vol, "SizeRemaining"),
                    HealthStatus: MapHealthStatus(GetUInt16(vol, "HealthStatus"))));
            }
        }
        catch (ManagementException)
        {
            // Partition has no mounted MSFT_Volume (e.g. MSR/OEM/RAW partition).
        }

        return list;
    }

    private static string GetString(ManagementBaseObject obj, string property)
    {
        try
        {
            return obj[property]?.ToString()?.Trim() ?? string.Empty;
        }
        catch (ManagementException)
        {
            return string.Empty;
        }
    }

    private static bool GetBool(ManagementBaseObject obj, string property)
    {
        try
        {
            return obj[property] is bool b && b;
        }
        catch (ManagementException)
        {
            return false;
        }
    }

    private static ushort GetUInt16(ManagementBaseObject obj, string property)
    {
        try
        {
            var val = obj[property];
            return val is null ? (ushort)0 : Convert.ToUInt16(val, System.Globalization.CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is ManagementException or FormatException or InvalidCastException or OverflowException)
        {
            return 0;
        }
    }

    private static uint GetUInt32(ManagementBaseObject obj, string property, uint fallback = 0)
    {
        try
        {
            var val = obj[property];
            return val is null ? fallback : Convert.ToUInt32(val, System.Globalization.CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is ManagementException or FormatException or InvalidCastException or OverflowException)
        {
            return fallback;
        }
    }

    private static ulong GetUInt64(ManagementBaseObject obj, string property)
    {
        try
        {
            var val = obj[property];
            return val is null ? 0UL : Convert.ToUInt64(val, System.Globalization.CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is ManagementException or FormatException or InvalidCastException or OverflowException)
        {
            return 0UL;
        }
    }

    private static ulong? GetNullableUInt64(ManagementBaseObject obj, string property)
    {
        try
        {
            var val = obj[property];
            return val is null ? null : Convert.ToUInt64(val, System.Globalization.CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is ManagementException or FormatException or InvalidCastException or OverflowException)
        {
            return null;
        }
    }

    private static char? GetDriveLetter(ManagementBaseObject obj, string property)
    {
        try
        {
            var val = obj[property];
            if (val is null)
            {
                return null;
            }

            char candidate;
            if (val is char c)
            {
                candidate = c;
            }
            else if (val is ushort u && u <= char.MaxValue)
            {
                candidate = (char)u;
            }
            else
            {
                var str = val.ToString();
                if (string.IsNullOrWhiteSpace(str))
                {
                    return null;
                }

                candidate = str.Trim()[0];
            }

            candidate = char.ToUpperInvariant(candidate);
            return candidate is >= 'A' and <= 'Z' ? candidate : null;
        }
        catch (ManagementException)
        {
            return null;
        }
    }

    private static string MapHealthStatus(ushort code) => code switch
    {
        0 => "Healthy",
        1 => "Warning",
        2 => "Unhealthy",
        _ => $"Unknown ({code})",
    };

    private static Dictionary<string, (bool IsLocked, string Status)> QueryBitLockerStatusBestEffort(CancellationToken ct)
    {
        var map = new Dictionary<string, (bool IsLocked, string Status)>(StringComparer.OrdinalIgnoreCase);

        try
        {
            var blScope = new ManagementScope(BitLockerNamespace);
            blScope.Connect();

            using var searcher = new ManagementObjectSearcher(
                blScope,
                new ObjectQuery("SELECT DeviceID, DriveLetter, ProtectionStatus, LockStatus FROM Win32_EncryptableVolume"));
            using var collection = searcher.Get();

            foreach (var item in collection)
            {
                ct.ThrowIfCancellationRequested();
                using var vol = item as ManagementObject;
                if (vol is null)
                {
                    continue;
                }

                var deviceId = GetString(vol, "DeviceID");
                var driveLetter = GetString(vol, "DriveLetter");
                var lockStatus = GetUInt32(vol, "LockStatus");
                var protectionStatus = GetUInt32(vol, "ProtectionStatus");

                // LockStatus: 0 = Unlocked, 1 = Locked.
                var isLocked = lockStatus == 1;
                var statusText = isLocked
                    ? "BitLocker Locked"
                    : protectionStatus == 1
                        ? "BitLocker Unlocked"
                        : "Not Encrypted";

                if (!string.IsNullOrWhiteSpace(deviceId))
                {
                    var normalizedId = deviceId.EndsWith('\\') ? deviceId : deviceId + "\\";
                    map[normalizedId] = (isLocked, statusText);
                }

                if (!string.IsNullOrWhiteSpace(driveLetter))
                {
                    map[driveLetter.Trim().ToUpperInvariant()] = (isLocked, statusText);
                }
            }
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException)
        {
            // BitLocker WMI provider may be unavailable on Windows Home or non-elevated runs.
        }

        return map;
    }

    private static (bool IsLocked, string Status) ResolveBitLockerInfo(
        Dictionary<string, (bool IsLocked, string Status)> map,
        string? volumeGuid,
        char? driveLetter)
    {
        if (!string.IsNullOrWhiteSpace(volumeGuid))
        {
            var normalized = volumeGuid.EndsWith('\\') ? volumeGuid : volumeGuid + "\\";
            if (map.TryGetValue(normalized, out var byGuid))
            {
                return byGuid;
            }
        }

        if (driveLetter is { } ch && map.TryGetValue($"{char.ToUpperInvariant(ch)}:", out var byLetter))
        {
            return byLetter;
        }

        return (false, "Not Encrypted");
    }

    private static string MapPartitionStyle(ushort code) => code switch
    {
        0 => "RAW",
        1 => "MBR",
        2 => "GPT",
        _ => $"Unknown ({code})",
    };

    private sealed record PartitionSnapshot(
        uint PartitionNumber,
        char? DriveLetter,
        bool IsBoot,
        bool IsSystem,
        bool IsReadOnly,
        ulong Size,
        List<VolumeSnapshot> Volumes);

    private sealed record VolumeSnapshot(
        string UniqueId,
        string ObjectId,
        char? DriveLetter,
        string FileSystem,
        string FileSystemLabel,
        ulong Size,
        ulong? SizeRemaining,
        string HealthStatus);
}
