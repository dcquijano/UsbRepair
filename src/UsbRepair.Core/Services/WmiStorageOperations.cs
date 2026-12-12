using System.Globalization;
using System.Management;
using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;
using UsbRepair.Core.Validation;

namespace UsbRepair.Core.Services;

/// <summary>
/// Direct Windows Storage WMI/CIM implementation (<c>root\Microsoft\Windows\Storage</c>)
/// calling strongly-typed CIM methods on <c>MSFT_Volume</c> and <c>MSFT_Disk</c>
/// rather than shelling out to <c>format.com</c> or <c>diskpart</c>.
/// </summary>
public sealed class WmiStorageOperations : IStorageOperations
{
    private const ushort PartitionStyleMbr = 1;
    private const ushort PartitionStyleGpt = 2;

    // Common Windows Storage / WMI return codes indicating the requested operation is not supported
    // on this volume (e.g., Repair -Scan on FAT32/exFAT).
    private static readonly HashSet<uint> UnsupportedReturnCodes =
    [
        1,      // Not Supported (CIM standard)
        50,     // ERROR_NOT_SUPPORTED
        43008,  // Operation not supported on this file system
        43022,  // Online scan not supported on FAT/exFAT
    ];

    public async Task<StorageRepairResult> RepairVolumeAsync(
        UsbVolumeInfo volume,
        StorageRepairAction action,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(volume);
        ArgumentNullException.ThrowIfNull(output);

        var volumeGuid = InputValidator.ValidateVolumeGuid(volume.VolumeGuid);
        output.Report($"[Storage API] Invoking MSFT_Volume.Repair ({action}) on {volumeGuid}...");

        var volumeObj = await Task.Run(() =>
        {
            var scope = CreateConnectedScope();
            return FindVolumeObject(scope, volumeGuid);
        }, ct).ConfigureAwait(false);
        using (volumeObj)
        {
            if (volumeObj is null)
            {
                return new StorageRepairResult(
                    ReturnValue: 404,
                    RepairStatus: VolumeRepairStatus.Failed,
                    IsUnsupported: false,
                    Message: $"Could not locate MSFT_Volume for {volumeGuid}.");
            }

            using var inParams = volumeObj.GetMethodParameters("Repair");
            switch (action)
            {
                case StorageRepairAction.Scan:
                    inParams["Scan"] = true;
                    break;
                case StorageRepairAction.SpotFix:
                    inParams["SpotFix"] = true;
                    break;
                case StorageRepairAction.OfflineScanAndFix:
                    inParams["OfflineScanAndFix"] = true;
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(action), action, "Unsupported repair action.");
            }

            try
            {
                using var outParams = await InvokeMethodAsync(volumeObj, "Repair", inParams, ct).ConfigureAwait(false);
                var returnValue = GetUInt32(outParams, "ReturnValue");
                var rawStatus = GetNullableUInt32(outParams, "Output");
                var repairStatus = rawStatus is not null && Enum.IsDefined(typeof(VolumeRepairStatus), rawStatus.Value)
                    ? (VolumeRepairStatus)rawStatus.Value
                    : VolumeRepairStatus.Unknown;

                var extended = ExtractExtendedStatus(outParams);

                if (returnValue == 0)
                {
                    var msg = $"MSFT_Volume.Repair ({action}) completed with status: {repairStatus}.";
                    output.Report($"[Storage API] {msg}");
                    return new StorageRepairResult(returnValue, repairStatus, IsUnsupported: false, msg);
                }

                var isUnsupported = UnsupportedReturnCodes.Contains(returnValue) ||
                                    (extended?.Contains("not supported", StringComparison.OrdinalIgnoreCase) ?? false);

                var failMsg = $"MSFT_Volume.Repair ({action}) returned code {returnValue}" +
                              (string.IsNullOrWhiteSpace(extended) ? "." : $": {extended}");
                output.Report($"[Storage API] {failMsg}");

                return new StorageRepairResult(returnValue, repairStatus, isUnsupported, failMsg);
            }
            catch (ManagementException ex) when (IsNotSupportedException(ex))
            {
                var msg = $"MSFT_Volume.Repair ({action}) is not supported for this volume ({ex.Message}).";
                output.Report($"[Storage API] {msg}");
                return new StorageRepairResult(1, VolumeRepairStatus.Unknown, IsUnsupported: true, msg);
            }
        }
    }

    public async Task<StorageOperationResult> FormatVolumeAsync(
        UsbVolumeInfo volume,
        TargetFileSystem fileSystem,
        string volumeLabel,
        bool quickFormat,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(volume);
        ArgumentNullException.ThrowIfNull(output);

        var volumeGuid = InputValidator.ValidateVolumeGuid(volume.VolumeGuid);
        var sanitizedLabel = InputValidator.ValidateVolumeLabel(volumeLabel, fileSystem);
        var fsName = fileSystem.ToStorageName();

        output.Report($"[Storage API] Formatting {volumeGuid} as {fsName} (Quick={quickFormat}, Label='{sanitizedLabel}')...");

        var volumeObj = await Task.Run(() =>
        {
            var scope = CreateConnectedScope();
            return FindVolumeObject(scope, volumeGuid);
        }, ct).ConfigureAwait(false);
        using (volumeObj)
        {
            if (volumeObj is null)
            {
                return new StorageOperationResult(false, 404, $"Could not locate MSFT_Volume for {volumeGuid}.");
            }

            using var inParams = volumeObj.GetMethodParameters("Format");
            inParams["FileSystem"] = fsName;
            if (!string.IsNullOrEmpty(sanitizedLabel))
            {
                inParams["FileSystemLabel"] = sanitizedLabel;
            }

            inParams["Full"] = !quickFormat;
            inParams["Force"] = true;

            using var outParams = await InvokeMethodAsync(volumeObj, "Format", inParams, ct).ConfigureAwait(false);
            var returnValue = GetUInt32(outParams, "ReturnValue");
            var extended = ExtractExtendedStatus(outParams);

            if (returnValue != 0)
            {
                var failMsg = $"MSFT_Volume.Format failed with code {returnValue}" +
                              (string.IsNullOrWhiteSpace(extended) ? "." : $": {extended}");
                output.Report($"[Storage API] {failMsg}");
                return new StorageOperationResult(false, returnValue, failMsg);
            }

            string? resultingGuid = volumeGuid;
            char? resultingLetter = volume.DriveLetter;

            if (outParams?["FormattedVolume"] is ManagementBaseObject formattedVol)
            {
                resultingGuid = formattedVol["UniqueId"]?.ToString()?.Trim() ?? resultingGuid;
                resultingLetter = ParseDriveLetter(formattedVol["DriveLetter"]) ?? resultingLetter;
            }

            var okMsg = $"Volume formatted successfully as {fsName}.";
            output.Report($"[Storage API] {okMsg}");
            return new StorageOperationResult(true, 0, okMsg, resultingGuid, resultingLetter);
        }
    }

    public async Task<StorageOperationResult> ClearInitializeAndFormatDiskAsync(
        UsbVolumeInfo volume,
        TargetFileSystem fileSystem,
        string volumeLabel,
        bool useGpt,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(volume);
        ArgumentNullException.ThrowIfNull(output);

        var sanitizedLabel = InputValidator.ValidateVolumeLabel(volumeLabel, fileSystem);
        var fsName = fileSystem.ToStorageName();

        var (scope, diskObj) = await Task.Run(() =>
        {
            var connectedScope = CreateConnectedScope();
            var foundDisk = FindDiskObject(connectedScope, volume.DiskUniqueId, volume.DiskNumber);
            return (connectedScope, foundDisk);
        }, ct).ConfigureAwait(false);

        using (diskObj)
        {
            if (diskObj is null)
            {
                return new StorageOperationResult(
                    false,
                    404,
                    $"Could not locate MSFT_Disk for disk {volume.DiskNumber} (UniqueId={volume.DiskUniqueId}).");
            }

            // 1. Clear-Disk -Number N -RemoveData -RemoveOEM
            output.Report($"[Storage API] Clearing disk {volume.DiskNumber} (MSFT_Disk.Clear RemoveData=true, RemoveOEM=true)...");
            using (var clearParams = diskObj.GetMethodParameters("Clear"))
            {
                clearParams["RemoveData"] = true;
                clearParams["RemoveOEM"] = true;
                using var clearResult = await InvokeMethodAsync(diskObj, "Clear", clearParams, ct).ConfigureAwait(false);
                var clearCode = GetUInt32(clearResult, "ReturnValue");
                if (clearCode != 0 && clearCode != 41001) // 41001 = Disk is already uninitialized/raw
                {
                    var ext = ExtractExtendedStatus(clearResult);
                    return new StorageOperationResult(false, clearCode, $"MSFT_Disk.Clear failed ({clearCode}): {ext}");
                }
            }

            // 2. Initialize-Disk
            var styleName = useGpt ? "GPT" : "MBR";
            output.Report($"[Storage API] Initializing disk {volume.DiskNumber} as {styleName}...");
            using (var initParams = diskObj.GetMethodParameters("Initialize"))
            {
                initParams["PartitionStyle"] = useGpt ? PartitionStyleGpt : PartitionStyleMbr;
                using var initResult = await InvokeMethodAsync(diskObj, "Initialize", initParams, ct).ConfigureAwait(false);
                var initCode = GetUInt32(initResult, "ReturnValue");
                if (initCode != 0)
                {
                    var ext = ExtractExtendedStatus(initResult);
                    return new StorageOperationResult(false, initCode, $"MSFT_Disk.Initialize failed ({initCode}): {ext}");
                }
            }

            // 3. New-Partition -UseMaximumSize -AssignDriveLetter
            output.Report($"[Storage API] Creating primary partition on disk {volume.DiskNumber}...");
            using (var partParams = diskObj.GetMethodParameters("CreatePartition"))
            {
                partParams["UseMaximumSize"] = true;
                partParams["AssignDriveLetter"] = true;
                using var partResult = await InvokeMethodAsync(diskObj, "CreatePartition", partParams, ct).ConfigureAwait(false);
                var partCode = GetUInt32(partResult, "ReturnValue");
                if (partCode != 0)
                {
                    var ext = ExtractExtendedStatus(partResult);
                    return new StorageOperationResult(false, partCode, $"MSFT_Disk.CreatePartition failed ({partCode}): {ext}");
                }
            }

            // 4. Wait briefly for Windows VolMgr to surface the new MSFT_Volume, then format it
            output.Report($"[Storage API] Waiting for Windows to mount new volume on disk {volume.DiskNumber}...");
            ManagementObject? newVolume = null;
            for (var attempt = 0; attempt < 20; attempt++)
            {
                ct.ThrowIfCancellationRequested();
                newVolume = await Task.Run(
                    () => FindFirstVolumeForDisk(scope, volume.DiskUniqueId, volume.DiskNumber),
                    ct).ConfigureAwait(false);
                if (newVolume is not null)
                {
                    break;
                }

                await Task.Delay(250, ct).ConfigureAwait(false);
            }

            if (newVolume is null)
            {
                return new StorageOperationResult(
                    false,
                    404,
                    $"Partition was created on disk {volume.DiskNumber}, but Windows did not expose an MSFT_Volume within 5 seconds.");
            }

            using (newVolume)
            {
                var newVolumeGuid = newVolume["UniqueId"]?.ToString()?.Trim();
                output.Report($"[Storage API] Formatting new volume {newVolumeGuid} as {fsName}...");

                using var fmtParams = newVolume.GetMethodParameters("Format");
                fmtParams["FileSystem"] = fsName;
                if (!string.IsNullOrEmpty(sanitizedLabel))
                {
                    fmtParams["FileSystemLabel"] = sanitizedLabel;
                }

                fmtParams["Full"] = false;
                fmtParams["Force"] = true;

                using var fmtResult = await InvokeMethodAsync(newVolume, "Format", fmtParams, ct).ConfigureAwait(false);
                var fmtCode = GetUInt32(fmtResult, "ReturnValue");
                if (fmtCode != 0)
                {
                    var ext = ExtractExtendedStatus(fmtResult);
                    return new StorageOperationResult(false, fmtCode, $"MSFT_Volume.Format after wipe failed ({fmtCode}): {ext}");
                }

                var finalLetter = ParseDriveLetter(newVolume["DriveLetter"]);
                if (fmtResult?["FormattedVolume"] is ManagementBaseObject formattedVol)
                {
                    newVolumeGuid = formattedVol["UniqueId"]?.ToString()?.Trim() ?? newVolumeGuid;
                    finalLetter = ParseDriveLetter(formattedVol["DriveLetter"]) ?? finalLetter;
                }

                var okMsg = $"Disk {volume.DiskNumber} cleared, initialized ({styleName}), partitioned, and formatted as {fsName}.";
                output.Report($"[Storage API] {okMsg}");
                return new StorageOperationResult(true, 0, okMsg, newVolumeGuid, finalLetter);
            }
        }
    }

    public async Task<StorageOperationResult> ClearDiskReadOnlyAsync(
        UsbVolumeInfo volume,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(volume);
        ArgumentNullException.ThrowIfNull(output);

        output.Report($"[Storage API] Clearing software Read-Only attribute on Disk {volume.DiskNumber} (MSFT_Disk.SetAttributes IsReadOnly=false)...");

        var (scope, diskObj) = await Task.Run(() =>
        {
            var connectedScope = CreateConnectedScope();
            var foundDisk = FindDiskObject(connectedScope, volume.DiskUniqueId, volume.DiskNumber);
            return (connectedScope, foundDisk);
        }, ct).ConfigureAwait(false);

        using (diskObj)
        {
            if (diskObj is null)
            {
                return new StorageOperationResult(
                    false,
                    404,
                    $"Could not locate MSFT_Disk for disk {volume.DiskNumber}.");
            }

            using var inParams = diskObj.GetMethodParameters("SetAttributes");
            inParams["IsReadOnly"] = false;

            using var outParams = await InvokeMethodAsync(diskObj, "SetAttributes", inParams, ct).ConfigureAwait(false);
            var code = GetUInt32(outParams, "ReturnValue");
            if (code != 0)
            {
                var ext = ExtractExtendedStatus(outParams);
                var fail = $"MSFT_Disk.SetAttributes(IsReadOnly=false) failed ({code}): {ext}";
                output.Report($"[Storage API] {fail}");
                return new StorageOperationResult(false, code, fail);
            }
        }

        // Re-query disk state to verify whether hardware/firmware still forces read-only mode.
        var stillReadOnly = await Task.Run(() =>
        {
            using var refreshed = FindDiskObject(scope, volume.DiskUniqueId, volume.DiskNumber);
            return refreshed is not null && refreshed["IsReadOnly"] is bool ro && ro;
        }, ct).ConfigureAwait(false);

        if (stillReadOnly)
        {
            const string hwLocked =
                "Windows cleared the software attribute, but the disk STILL reports IsReadOnly=true. This typically indicates a physical write-protect switch or failing flash memory that entered permanent hardware read-only mode (create a disk image to recover data).";
            output.Report($"[Storage API] {hwLocked}");
            return new StorageOperationResult(false, 19, hwLocked);
        }

        var ok = $"Read-Only attribute cleared on Disk {volume.DiskNumber}. The drive is now writable.";
        output.Report($"[Storage API] {ok}");
        return new StorageOperationResult(true, 0, ok, volume.VolumeGuid, volume.DriveLetter);
    }

    private static ManagementScope CreateConnectedScope()
    {
        var scope = new ManagementScope(WmiDriveProvider.StorageNamespace);
        scope.Connect();
        return scope;
    }

    private static ManagementObject? FindVolumeObject(ManagementScope scope, string volumeGuid)
    {
        var escaped = InputValidator.EscapeWqlString(volumeGuid);
        var query = new ObjectQuery($"SELECT * FROM MSFT_Volume WHERE UniqueId = '{escaped}'");
        using var searcher = new ManagementObjectSearcher(scope, query);
        using var results = searcher.Get();
        foreach (var item in results)
        {
            if (item is ManagementObject mo)
            {
                return mo;
            }
        }

        return null;
    }

    private static ManagementObject? FindDiskObject(ManagementScope scope, string diskUniqueId, uint expectedDiskNumber)
    {
        var escaped = InputValidator.EscapeWqlString(diskUniqueId);
        var query = new ObjectQuery($"SELECT * FROM MSFT_Disk WHERE UniqueId = '{escaped}'");
        using var searcher = new ManagementObjectSearcher(scope, query);
        using var results = searcher.Get();
        foreach (var item in results)
        {
            if (item is ManagementObject mo)
            {
                var number = GetUInt32(mo, "Number");
                if (number == expectedDiskNumber)
                {
                    return mo;
                }

                mo.Dispose();
            }
        }

        return null;
    }

    private static ManagementObject? FindFirstVolumeForDisk(ManagementScope scope, string diskUniqueId, uint diskNumber)
    {
        using var disk = FindDiskObject(scope, diskUniqueId, diskNumber);
        if (disk is null)
        {
            return null;
        }

        try
        {
            using var parts = disk.GetRelated("MSFT_Partition");
            foreach (var partBase in parts)
            {
                using var part = partBase as ManagementObject;
                if (part is null)
                {
                    continue;
                }

                using var vols = part.GetRelated("MSFT_Volume");
                foreach (var volBase in vols)
                {
                    if (volBase is ManagementObject vol)
                    {
                        return vol;
                    }
                }
            }
        }
        catch (ManagementException)
        {
            return null;
        }

        return null;
    }

    private static async Task<ManagementBaseObject?> InvokeMethodAsync(
        ManagementObject target,
        string methodName,
        ManagementBaseObject? inParams,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var tcs = new TaskCompletionSource<ManagementBaseObject?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var observer = new ManagementOperationObserver();
        ManagementBaseObject? resultObject = null;

        void OnObjectReady(object sender, ObjectReadyEventArgs e)
        {
            resultObject = e.NewObject;
        }

        void OnCompleted(object sender, CompletedEventArgs e)
        {
            if (e.Status == ManagementStatus.OperationCanceled || ct.IsCancellationRequested)
            {
                resultObject?.Dispose();
                tcs.TrySetCanceled(ct);
                return;
            }

            if (e.Status != ManagementStatus.NoError)
            {
                resultObject?.Dispose();
                var detail = e.StatusObject?["Description"]?.ToString()
                             ?? e.StatusObject?["Message"]?.ToString()
                             ?? e.Status.ToString();
                tcs.TrySetException(new InvalidOperationException(
                    $"WMI method '{methodName}' failed with status {e.Status}: {detail}"));
                return;
            }

            tcs.TrySetResult(resultObject);
        }

        observer.ObjectReady += OnObjectReady;
        observer.Completed += OnCompleted;

        using var reg = ct.Register(() =>
        {
            try
            {
                observer.Cancel();
            }
            catch (ManagementException)
            {
            }
            catch (System.Runtime.InteropServices.COMException)
            {
            }

            tcs.TrySetCanceled(ct);
        });

        try
        {
            target.InvokeMethod(observer, methodName, inParams, new InvokeMethodOptions());
            return await tcs.Task.ConfigureAwait(false);
        }
        finally
        {
            observer.ObjectReady -= OnObjectReady;
            observer.Completed -= OnCompleted;
        }
    }

    private static uint GetUInt32(ManagementBaseObject? obj, string property)
    {
        if (obj is null)
        {
            return 0;
        }

        try
        {
            var val = obj[property];
            return val is null ? 0u : Convert.ToUInt32(val, CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is ManagementException or FormatException or InvalidCastException or OverflowException)
        {
            return 0;
        }
    }

    private static uint? GetNullableUInt32(ManagementBaseObject? obj, string property)
    {
        if (obj is null)
        {
            return null;
        }

        try
        {
            var val = obj[property];
            return val is null ? null : Convert.ToUInt32(val, CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is ManagementException or FormatException or InvalidCastException or OverflowException)
        {
            return null;
        }
    }

    private static string? ExtractExtendedStatus(ManagementBaseObject? outParams)
    {
        try
        {
            if (outParams?["ExtendedStatus"] is ManagementBaseObject ext)
            {
                var desc = ext["Description"]?.ToString()?.Trim();
                var msg = ext["Message"]?.ToString()?.Trim();
                if (!string.IsNullOrWhiteSpace(desc))
                {
                    return desc;
                }

                if (!string.IsNullOrWhiteSpace(msg))
                {
                    return msg;
                }
            }
        }
        catch (ManagementException)
        {
        }

        return null;
    }

    private static char? ParseDriveLetter(object? val)
    {
        if (val is null)
        {
            return null;
        }

        var ch = val switch
        {
            char c => c,
            ushort u when u <= char.MaxValue => (char)u,
            _ => val.ToString()?.Trim() is { Length: > 0 } s ? s[0] : '\0',
        };

        ch = char.ToUpperInvariant(ch);
        return ch is >= 'A' and <= 'Z' ? ch : null;
    }

    private static bool IsNotSupportedException(ManagementException ex) =>
        ex.ErrorCode is ManagementStatus.NotSupported or ManagementStatus.InvalidMethodParameters or ManagementStatus.ProviderNotCapable;
}
