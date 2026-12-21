using UsbRepair.Core.Models;

namespace UsbRepair.Core.Interfaces;

public enum StorageRepairAction
{
    Scan,
    SpotFix,
    OfflineScanAndFix,
}

public sealed record StorageRepairResult(
    uint ReturnValue,
    VolumeRepairStatus RepairStatus,
    bool IsUnsupported,
    string Message);

public sealed record StorageOperationResult(
    bool Succeeded,
    uint ReturnValue,
    string Message,
    string? ResultingVolumeGuid = null,
    char? ResultingDriveLetter = null);

/// <summary>
/// Typed wrapper over Windows Storage WMI/CIM methods (<c>MSFT_Volume.Repair</c>,
/// <c>MSFT_Volume.Format</c>, <c>MSFT_Disk.Clear</c>, <c>Initialize</c>, <c>CreatePartition</c>).
/// </summary>
public interface IStorageOperations
{
    Task<StorageRepairResult> RepairVolumeAsync(
        UsbVolumeInfo volume,
        StorageRepairAction action,
        IProgress<string> output,
        CancellationToken ct);

    Task<StorageOperationResult> FormatVolumeAsync(
        UsbVolumeInfo volume,
        TargetFileSystem fileSystem,
        string volumeLabel,
        bool quickFormat,
        IProgress<string> output,
        CancellationToken ct,
        uint? allocationUnitSizeBytes = null);

    Task<StorageOperationResult> ClearInitializeAndFormatDiskAsync(
        UsbVolumeInfo volume,
        TargetFileSystem fileSystem,
        string volumeLabel,
        bool useGpt,
        IProgress<string> output,
        CancellationToken ct,
        uint? allocationUnitSizeBytes = null);

    /// <summary>
    /// Clears the software read-only attribute on a disk via <c>MSFT_Disk.SetAttributes(IsReadOnly: false)</c>
    /// and verifies whether the attribute actually cleared (distinguishing software lock from dead hardware flash).
    /// </summary>
    Task<StorageOperationResult> ClearDiskReadOnlyAsync(
        UsbVolumeInfo volume,
        IProgress<string> output,
        CancellationToken ct);
}
