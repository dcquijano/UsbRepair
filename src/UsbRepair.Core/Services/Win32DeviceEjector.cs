using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;
using UsbRepair.Core.Validation;

namespace UsbRepair.Core.Services;

/// <summary>
/// Safely flushes, locks, dismounts, and ejects a USB volume using Win32 storage IOCTLs
/// (<c>FSCTL_LOCK_VOLUME</c>, <c>FSCTL_DISMOUNT_VOLUME</c>, <c>IOCTL_STORAGE_MEDIA_REMOVAL</c>,
/// <c>IOCTL_STORAGE_EJECT_MEDIA</c>).
/// </summary>
public sealed class Win32DeviceEjector : IDeviceEjector
{
    private const uint FsctlLockVolume = 0x00090018;
    private const uint FsctlDismountVolume = 0x00090020;
    private const uint IoctlStorageMediaRemoval = 0x002D4804;
    private const uint IoctlStorageEjectMedia = 0x002D4808;

    public Task<OperationResult> SafeEjectAsync(
        UsbVolumeInfo volume,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(volume);
        ArgumentNullException.ThrowIfNull(output);

        return Task.Run(() => SafeEjectCore(volume, output, ct), ct);
    }

    private static OperationResult SafeEjectCore(UsbVolumeInfo volume, IProgress<string> output, CancellationToken ct)
    {
        string devicePath;
        if (volume.DriveLetter is not null)
        {
            var selector = InputValidator.ValidateDriveLetter(volume.DriveLetter);
            devicePath = $@"\\.\{selector}";
        }
        else if (InputValidator.IsValidVolumeGuid(volume.VolumeGuid))
        {
            devicePath = volume.VolumeGuid!.TrimEnd('\\');
        }
        else
        {
            return OperationResult.Fail("Target has no mounted drive letter or Volume GUID to eject.");
        }

        output.Report($"[Safe Eject] Locking and dismounting {devicePath}...");

        try
        {
            using var handle = File.OpenHandle(
                devicePath,
                FileMode.Open,
                FileAccess.ReadWrite,
                FileShare.ReadWrite);

            // Retry volume lock briefly in case Explorer or Defender holds a transient handle.
            var locked = false;
            for (var attempt = 0; attempt < 5; attempt++)
            {
                ct.ThrowIfCancellationRequested();
                if (DeviceIoControl(handle, FsctlLockVolume, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, IntPtr.Zero))
                {
                    locked = true;
                    break;
                }

                Thread.Sleep(250);
            }

            if (!locked)
            {
                var err = Marshal.GetLastWin32Error();
                var busyMsg = $"Cannot safely eject {devicePath}: volume is in use by another program or Explorer window (Win32 error {err}). Close open files/folders and try again.";
                output.Report($"[Safe Eject] {busyMsg}");
                return OperationResult.Fail(busyMsg);
            }

            if (!DeviceIoControl(handle, FsctlDismountVolume, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, IntPtr.Zero))
            {
                var err = Marshal.GetLastWin32Error();
                var dismountMsg = $"Failed to dismount {devicePath} (Win32 error {err}).";
                output.Report($"[Safe Eject] {dismountMsg}");
                return OperationResult.Fail(dismountMsg);
            }

            // Best-effort clear prevent-removal flag and issue eject media IOCTL.
            var allowRemoval = Marshal.AllocHGlobal(1);
            try
            {
                Marshal.WriteByte(allowRemoval, 0);
                _ = DeviceIoControl(handle, IoctlStorageMediaRemoval, allowRemoval, 1, IntPtr.Zero, 0, out _, IntPtr.Zero);
            }
            finally
            {
                Marshal.FreeHGlobal(allowRemoval);
            }

            var ejected = DeviceIoControl(handle, IoctlStorageEjectMedia, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, IntPtr.Zero);
            var msg = ejected
                ? $"Safely dismounted and ejected {volume.EffectiveModel} ({volume.DriveSelector ?? $"Disk {volume.DiskNumber}"}). You may now unplug the USB drive."
                : $"Safely locked and dismounted {volume.EffectiveModel} ({volume.DriveSelector ?? $"Disk {volume.DiskNumber}"}). All writes are flushed; it is safe to unplug.";

            output.Report($"[Safe Eject] {msg}");
            return OperationResult.Ok(msg);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            var errMsg = $"Safe eject failed for {devicePath}: {ex.Message}";
            output.Report($"[Safe Eject] {errMsg}");
            return OperationResult.Fail(errMsg);
        }
    }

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
}
