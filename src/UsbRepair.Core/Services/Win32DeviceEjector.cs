using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;
using UsbRepair.Core.Validation;

namespace UsbRepair.Core.Services;

/// <summary>
/// Safely flushes, locks, dismounts, and ejects a USB disk/volume using Win32 storage IOCTLs
/// (<c>FlushFileBuffers</c>, <c>FSCTL_LOCK_VOLUME</c>, <c>FSCTL_DISMOUNT_VOLUME</c>,
/// <c>IOCTL_STORAGE_MEDIA_REMOVAL</c>, <c>IOCTL_STORAGE_EJECT_MEDIA</c>) and
/// <c>CM_Request_Device_EjectW</c> for external USB SSDs/HDDs.
/// </summary>
public sealed class Win32DeviceEjector : IDeviceEjector
{
    private const uint FsctlLockVolume = 0x00090018;
    private const uint FsctlDismountVolume = 0x00090020;
    private const uint IoctlStorageMediaRemoval = 0x002D4804;
    private const uint IoctlStorageEjectMedia = 0x002D4808;
    private const uint IoctlStorageGetDeviceNumber = 0x002D1080;

    private const uint DigcfPresent = 0x02;
    private const uint DigcfDeviceInterface = 0x10;
    private const int CrSuccess = 0;

    private static readonly Guid GuidDevInterfaceDisk = new("53F56307-B6BF-11D0-94F2-00A0C91EFB8B");

    public Task<OperationResult> SafeEjectAsync(
        UsbVolumeInfo volume,
        IProgress<string> output,
        CancellationToken ct) => SafeEjectDiskAsync(volume, [volume], output, ct);

    public Task<OperationResult> SafeEjectDiskAsync(
        UsbVolumeInfo volume,
        IReadOnlyList<UsbVolumeInfo> siblingVolumes,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(volume);
        ArgumentNullException.ThrowIfNull(siblingVolumes);
        ArgumentNullException.ThrowIfNull(output);

        return Task.Run(() => SafeEjectCore(volume, siblingVolumes, output, ct), ct);
    }

    private static OperationResult SafeEjectCore(
        UsbVolumeInfo primaryVolume,
        IReadOnlyList<UsbVolumeInfo> siblingVolumes,
        IProgress<string> output,
        CancellationToken ct)
    {
        var targets = new List<string>();
        var allCandidates = siblingVolumes.Count > 0 ? siblingVolumes : [primaryVolume];
        foreach (var vol in allCandidates)
        {
            var path = ResolveVolumeDevicePath(vol);
            if (path is not null && !targets.Contains(path, StringComparer.OrdinalIgnoreCase))
            {
                targets.Add(path);
            }
        }

        if (targets.Count == 0)
        {
            output.Report($"[Safe Eject] Disk {primaryVolume.DiskNumber} has no mounted volume; attempting OS-level PnP eject...");
            var pnpOnly = TryRequestDeviceEject(primaryVolume.DiskNumber, out var veto);
            if (pnpOnly)
            {
                var okMsg = $"Safely ejected unmounted device {primaryVolume.EffectiveModel} (Disk {primaryVolume.DiskNumber}). You may now unplug the USB drive.";
                output.Report($"[Safe Eject] {okMsg}");
                return OperationResult.Ok(okMsg);
            }

            var failMsg = string.IsNullOrWhiteSpace(veto)
                ? $"Disk {primaryVolume.DiskNumber} has no mounted drive letter or Volume GUID, and Windows could not PnP-eject it."
                : $"Could not eject unmounted Disk {primaryVolume.DiskNumber}: {veto}";
            output.Report($"[Safe Eject] {failMsg}");
            return OperationResult.Fail(failMsg);
        }

        var lockedHandles = new List<SafeFileHandle>();
        try
        {
            foreach (var devicePath in targets)
            {
                ct.ThrowIfCancellationRequested();
                output.Report($"[Safe Eject] Flushing, locking, and dismounting {devicePath}...");

                var handle = File.OpenHandle(
                    devicePath,
                    FileMode.Open,
                    FileAccess.ReadWrite,
                    FileShare.ReadWrite);

                var locked = false;
                for (var attempt = 0; attempt < 5; attempt++)
                {
                    ct.ThrowIfCancellationRequested();
                    if (DeviceIoControl(handle, FsctlLockVolume, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, IntPtr.Zero))
                    {
                        locked = true;
                        break;
                    }

                    if (ct.WaitHandle.WaitOne(250))
                    {
                        handle.Dispose();
                        ct.ThrowIfCancellationRequested();
                    }
                }

                if (!locked)
                {
                    var err = Marshal.GetLastWin32Error();
                    handle.Dispose();
                    var busyMsg = $"Cannot safely eject {devicePath}: volume is in use by another program or Explorer window (Win32 error {err}). Close open files/folders and try again.";
                    output.Report($"[Safe Eject] {busyMsg}");
                    return OperationResult.Fail(busyMsg);
                }

                lockedHandles.Add(handle);
                _ = FlushFileBuffers(handle);

                if (!DeviceIoControl(handle, FsctlDismountVolume, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, IntPtr.Zero))
                {
                    var err = Marshal.GetLastWin32Error();
                    var dismountMsg = $"Failed to dismount {devicePath} (Win32 error {err}).";
                    output.Report($"[Safe Eject] {dismountMsg}");
                    return OperationResult.Fail(dismountMsg);
                }
            }

            // Issue media eject on the first locked volume (best effort).
            var mediaEjected = false;
            var primaryHandle = lockedHandles[0];
            var allowRemoval = Marshal.AllocHGlobal(1);
            try
            {
                Marshal.WriteByte(allowRemoval, 0);
                _ = DeviceIoControl(primaryHandle, IoctlStorageMediaRemoval, allowRemoval, 1, IntPtr.Zero, 0, out _, IntPtr.Zero);
            }
            finally
            {
                Marshal.FreeHGlobal(allowRemoval);
            }

            mediaEjected = DeviceIoControl(primaryHandle, IoctlStorageEjectMedia, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, IntPtr.Zero);

            // Release volume handles before requesting OS-level PnP eject for external USB SSDs/HDDs.
            foreach (var handle in lockedHandles)
            {
                handle.Dispose();
            }

            lockedHandles.Clear();

            var pnpEjected = TryRequestDeviceEject(primaryVolume.DiskNumber, out var vetoReason);
            if (!pnpEjected && !string.IsNullOrWhiteSpace(vetoReason))
            {
                output.Report($"[Safe Eject] Windows PnP eject note: {vetoReason}");
            }

            var displayTarget = primaryVolume.DriveSelector ?? $"Disk {primaryVolume.DiskNumber}";
            var msg = pnpEjected || mediaEjected
                ? $"Safely dismounted and ejected {primaryVolume.EffectiveModel} ({displayTarget}). You may now unplug the USB drive."
                : $"Safely locked, flushed, and dismounted {targets.Count} volume(s) on {primaryVolume.EffectiveModel} ({displayTarget}). All writes are flushed; it is safe to unplug.";

            output.Report($"[Safe Eject] {msg}");
            return OperationResult.Ok(msg);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            var errMsg = $"Safe eject failed for Disk {primaryVolume.DiskNumber}: {ex.Message}";
            output.Report($"[Safe Eject] {errMsg}");
            return OperationResult.Fail(errMsg);
        }
        finally
        {
            foreach (var handle in lockedHandles)
            {
                handle.Dispose();
            }
        }
    }

    private static string? ResolveVolumeDevicePath(UsbVolumeInfo volume)
    {
        if (volume.DriveLetter is not null)
        {
            var selector = InputValidator.ValidateDriveLetter(volume.DriveLetter);
            return $@"\\.\{selector}";
        }

        if (InputValidator.IsValidVolumeGuid(volume.VolumeGuid))
        {
            return volume.VolumeGuid!.TrimEnd('\\');
        }

        return null;
    }

    private static bool TryRequestDeviceEject(uint targetDiskNumber, out string? vetoReason)
    {
        vetoReason = null;
        var devInfoSet = SetupDiGetClassDevs(
            in GuidDevInterfaceDisk,
            null,
            IntPtr.Zero,
            DigcfPresent | DigcfDeviceInterface);

        if (devInfoSet == IntPtr.Zero || devInfoSet == new IntPtr(-1))
        {
            return false;
        }

        try
        {
            uint index = 0;
            var ifaceData = new SpDeviceInterfaceData { cbSize = (uint)Marshal.SizeOf<SpDeviceInterfaceData>() };

            while (SetupDiEnumDeviceInterfaces(devInfoSet, IntPtr.Zero, in GuidDevInterfaceDisk, index, ref ifaceData))
            {
                index++;
                _ = SetupDiGetDeviceInterfaceDetail(devInfoSet, ref ifaceData, IntPtr.Zero, 0, out var requiredSize, IntPtr.Zero);
                if (requiredSize == 0)
                {
                    continue;
                }

                var detailBuffer = Marshal.AllocHGlobal((int)requiredSize);
                try
                {
                    // On 64-bit Windows, SP_DEVICE_INTERFACE_DETAIL_DATA_W.cbSize is 8 bytes.
                    Marshal.WriteInt32(detailBuffer, IntPtr.Size == 8 ? 8 : 6);
                    var devInfoData = new SpDevInfoData { cbSize = (uint)Marshal.SizeOf<SpDevInfoData>() };
                    if (!SetupDiGetDeviceInterfaceDetail(devInfoSet, ref ifaceData, detailBuffer, requiredSize, out _, ref devInfoData))
                    {
                        continue;
                    }

                    var devicePath = Marshal.PtrToStringUni(IntPtr.Add(detailBuffer, 4));
                    if (string.IsNullOrWhiteSpace(devicePath))
                    {
                        continue;
                    }

                    if (TryGetDiskNumber(devicePath) != targetDiskNumber)
                    {
                        continue;
                    }

                    // Walk up to the parent USB bridge ONLY when it has a single child device,
                    // so ejecting one slot of a multi-slot card reader won't disconnect sibling slots.
                    var targetDevInst = devInfoData.DevInst;
                    if (CM_Get_Parent(out var parentDevInst, devInfoData.DevInst, 0) == CrSuccess &&
                        IsSingleChildDevice(parentDevInst))
                    {
                        targetDevInst = parentDevInst;
                    }

                    var vetoName = new char[260];
                    var cr = CM_Request_Device_Eject(targetDevInst, out var vetoType, vetoName, vetoName.Length, 0);
                    if (cr == CrSuccess)
                    {
                        return true;
                    }

                    var vetoText = new string(vetoName).TrimEnd('\0');
                    vetoReason = $"CM_Request_Device_Eject returned {cr} (veto={vetoType}: {vetoText}).";
                    return false;
                }
                finally
                {
                    Marshal.FreeHGlobal(detailBuffer);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DllNotFoundException or EntryPointNotFoundException)
        {
            vetoReason = ex.Message;
        }
        finally
        {
            _ = SetupDiDestroyDeviceInfoList(devInfoSet);
        }

        return false;
    }

    private const uint FileShareRead = 0x00000001;
    private const uint FileShareWrite = 0x00000002;
    private const uint OpenExisting = 3;

    private static uint? TryGetDiskNumber(string devicePath)
    {
        try
        {
            // File.OpenHandle rejects FileAccess == 0 in .NET 10; use CreateFileW directly for metadata-only IOCTL access.
            using var handle = CreateFileW(
                devicePath,
                dwDesiredAccess: 0,
                dwShareMode: FileShareRead | FileShareWrite,
                lpSecurityAttributes: IntPtr.Zero,
                dwCreationDisposition: OpenExisting,
                dwFlagsAndAttributes: 0,
                hTemplateFile: IntPtr.Zero);

            if (handle.IsInvalid)
            {
                return null;
            }

            var size = Marshal.SizeOf<StorageDeviceNumber>();
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                if (DeviceIoControl(handle, IoctlStorageGetDeviceNumber, IntPtr.Zero, 0, buffer, (uint)size, out _, IntPtr.Zero))
                {
                    var sdn = Marshal.PtrToStructure<StorageDeviceNumber>(buffer);
                    return sdn.DeviceNumber;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
        }

        return null;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        IntPtr lpInBuffer,
        uint nInBufferSize,
        IntPtr lpOutBuffer,
        uint nOutBufferSize,
        out uint lpBytesReturned,
        IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FlushFileBuffers(SafeFileHandle hFile);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr SetupDiGetClassDevs(
        in Guid classGuid,
        string? enumerator,
        IntPtr hwndParent,
        uint flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiEnumDeviceInterfaces(
        IntPtr deviceInfoSet,
        IntPtr deviceInfoData,
        in Guid interfaceClassGuid,
        uint memberIndex,
        ref SpDeviceInterfaceData deviceInterfaceData);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiGetDeviceInterfaceDetail(
        IntPtr deviceInfoSet,
        ref SpDeviceInterfaceData deviceInterfaceData,
        IntPtr deviceInterfaceDetailData,
        uint deviceInterfaceDetailDataSize,
        out uint requiredSize,
        IntPtr deviceInfoData);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiGetDeviceInterfaceDetail(
        IntPtr deviceInfoSet,
        ref SpDeviceInterfaceData deviceInterfaceData,
        IntPtr deviceInterfaceDetailData,
        uint deviceInterfaceDetailDataSize,
        out uint requiredSize,
        ref SpDevInfoData deviceInfoData);

    [DllImport("setupapi.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr deviceInfoSet);

    private static bool IsSingleChildDevice(uint parentDevInst)
    {
        if (CM_Get_Child(out var firstChild, parentDevInst, 0) != CrSuccess)
        {
            return false;
        }

        // If a sibling exists, the parent hosts multiple devices (e.g., multi-slot card reader / multi-LUN dock).
        return CM_Get_Sibling(out _, firstChild, 0) != CrSuccess;
    }

    [DllImport("cfgmgr32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int CM_Get_Parent(out uint pdnDevInst, uint dnDevInst, uint ulFlags);

    [DllImport("cfgmgr32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int CM_Get_Child(out uint pdnDevInst, uint dnDevInst, uint ulFlags);

    [DllImport("cfgmgr32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int CM_Get_Sibling(out uint pdnDevInst, uint dnDevInst, uint ulFlags);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int CM_Request_Device_Eject(
        uint dnDevInst,
        out int pVetoType,
        [Out] char[] pszVetoName,
        int ulNameLength,
        uint ulFlags);

    [StructLayout(LayoutKind.Sequential)]
    private struct SpDeviceInterfaceData
    {
        public uint cbSize;
        public Guid InterfaceClassGuid;
        public uint Flags;
        public IntPtr Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SpDevInfoData
    {
        public uint cbSize;
        public Guid ClassGuid;
        public uint DevInst;
        public IntPtr Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StorageDeviceNumber
    {
        public uint DeviceType;
        public uint DeviceNumber;
        public uint PartitionNumber;
    }
}
