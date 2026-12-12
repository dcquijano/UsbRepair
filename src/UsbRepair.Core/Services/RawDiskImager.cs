using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;
using UsbRepair.Core.Validation;

namespace UsbRepair.Core.Services;

/// <summary>
/// Abstraction over raw block/sector reading so bad-sector and resume handling can be exhaustively unit-tested.
/// </summary>
public interface IRawBlockReader : IDisposable
{
    ulong TotalBytes { get; }
    uint SectorSize { get; }

    /// <summary>
    /// Reads up to <paramref name="count"/> bytes starting at <paramref name="offset"/>.
    /// Throws <see cref="IOException"/> on hardware/CRC read error.
    /// </summary>
    int ReadAt(ulong offset, byte[] buffer, int count);
}

/// <summary>
/// Sector-by-sector raw disk/volume imager designed for failing USB media.
/// - Best-effort Win32 volume lock (<c>FSCTL_LOCK_VOLUME</c>) prevents concurrent OS writes during imaging.
/// - Supports resuming interrupted images from <c># LastCompletedOffset:</c> in <c>.badsectors.log</c>.
/// - Reports live throughput (MB/s) and ETA.
/// - Drops down to single-sector reads on any I/O error, retries once, zero-fills unreadable blocks,
///   and logs exact bad LBAs.
/// </summary>
public sealed class RawDiskImager : IDiskImager
{
    private const uint FsctlLockVolume = 0x00090018;
    private const uint FsctlUnlockVolume = 0x0009001C;
    private const string CheckpointPrefix = "# LastCompletedOffset:";

    private readonly Func<string, ulong, uint, IRawBlockReader> _readerFactory;
    private readonly bool _useCustomReader;

    public RawDiskImager(Func<string, ulong, uint, IRawBlockReader>? readerFactory = null)
    {
        _useCustomReader = readerFactory is not null;
        _readerFactory = readerFactory ?? OpenWin32BlockReader;
    }

    public async Task<DiskImageResult> CreateImageAsync(
        UsbVolumeInfo volume,
        DiskImageRequest request,
        IProgress<string> output,
        IProgress<double>? percentProgress,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(volume);
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(output);

        var destPath = InputValidator.ValidateImageDestinationPath(request.DestinationImagePath, volume.DriveLetter);
        var logPath = string.IsNullOrWhiteSpace(request.BadSectorLogPath)
            ? destPath + ".badsectors.log"
            : InputValidator.ValidateImageDestinationPath(request.BadSectorLogPath, volume.DriveLetter);

        var sectorSize = volume.LogicalSectorSize is >= 512 and <= 65536 ? volume.LogicalSectorSize : 512u;
        string sourceDevicePath;
        ulong expectedTotalBytes;

        if (request.ImageWholeDisk || string.IsNullOrWhiteSpace(volume.VolumeGuid))
        {
            sourceDevicePath = volume.ToIdentity().PhysicalDrivePath;
            expectedTotalBytes = volume.DiskSizeBytes;
        }
        else
        {
            // Device handle path for a volume GUID must omit the trailing backslash.
            sourceDevicePath = InputValidator.ValidateVolumeGuid(volume.VolumeGuid).TrimEnd('\\');
            expectedTotalBytes = volume.EffectiveSizeBytes;
        }

        if (expectedTotalBytes == 0)
        {
            throw new InvalidOperationException("Cannot image a target reporting 0 bytes.");
        }

        ulong resumeOffset = 0;
        var priorBadSectors = new List<ulong>();
        var resuming = false;

        if (request.ResumeFromExisting && File.Exists(destPath) && File.Exists(logPath))
        {
            var (parsedOffset, parsedBad) = TryReadResumeCheckpoint(logPath, destPath, sectorSize, expectedTotalBytes);
            if (parsedOffset > 0 && parsedOffset < expectedTotalBytes)
            {
                resumeOffset = parsedOffset;
                priorBadSectors = parsedBad;
                resuming = true;
            }
        }

        if (!resuming)
        {
            CheckDestinationFreeSpace(destPath, expectedTotalBytes);
        }
        else
        {
            CheckDestinationFreeSpace(destPath, expectedTotalBytes - resumeOffset);
        }

        var destDir = Path.GetDirectoryName(destPath);
        if (!string.IsNullOrEmpty(destDir))
        {
            Directory.CreateDirectory(destDir);
        }

        var logDir = Path.GetDirectoryName(logPath);
        if (!string.IsNullOrEmpty(logDir))
        {
            Directory.CreateDirectory(logDir);
        }

        var alignedChunkSize = AlignChunkSize(request.ChunkSizeBytes, sectorSize);

        output.Report($"[Imaging] Opening source '{sourceDevicePath}' ({UsbVolumeInfo.FormatBytes(expectedTotalBytes)}, sector={sectorSize} B)...");
        if (resuming)
        {
            output.Report($"[Imaging] Resuming existing image from offset {UsbVolumeInfo.FormatBytes(resumeOffset)} ({priorBadSectors.Count} prior bad sector(s)).");
        }
        else
        {
            output.Report($"[Imaging] Writing image to '{destPath}'...");
        }

        return await Task.Run(() => CopyWithBadSectorRecovery(
            volume,
            sourceDevicePath,
            expectedTotalBytes,
            sectorSize,
            alignedChunkSize,
            destPath,
            logPath,
            resuming,
            resumeOffset,
            priorBadSectors,
            output,
            percentProgress,
            ct), ct).ConfigureAwait(false);
    }

    private DiskImageResult CopyWithBadSectorRecovery(
        UsbVolumeInfo volume,
        string sourceDevicePath,
        ulong expectedTotalBytes,
        uint sectorSize,
        int chunkSize,
        string destPath,
        string logPath,
        bool resuming,
        ulong resumeOffset,
        List<ulong> badSectorOffsets,
        IProgress<string> output,
        IProgress<double>? percentProgress,
        CancellationToken ct)
    {
        SafeFileHandle? volumeLockHandle = null;
        var volumeLocked = false;
        if (!_useCustomReader && InputValidator.IsValidVolumeGuid(volume.VolumeGuid))
        {
            (volumeLockHandle, volumeLocked) = TryAcquireVolumeLock(volume.VolumeGuid!, output);
        }

        ulong offset = resumeOffset;
        var buffer = new byte[chunkSize];
        var sectorBuffer = new byte[sectorSize];
        var lastReportedPercent = -1;
        var stopwatch = Stopwatch.StartNew();
        ulong bytesThisSession = 0;

        try
        {
            using var reader = _readerFactory(sourceDevicePath, expectedTotalBytes, sectorSize);
            var totalBytes = reader.TotalBytes > 0 ? reader.TotalBytes : expectedTotalBytes;

            using var destStream = new FileStream(
                destPath,
                resuming ? FileMode.OpenOrCreate : FileMode.Create,
                FileAccess.Write,
                FileShare.None,
                bufferSize: Math.Min(chunkSize, 1024 * 1024),
                FileOptions.SequentialScan);

            if (resuming)
            {
                destStream.Seek((long)resumeOffset, SeekOrigin.Begin);
            }

            using var logWriter = new StreamWriter(logPath, append: resuming, Encoding.UTF8);
            if (!resuming)
            {
                logWriter.WriteLine("# UsbRepair Disk Image Bad-Sector Log");
                logWriter.WriteLine($"# StartedUtc: {DateTimeOffset.UtcNow:O}");
                logWriter.WriteLine($"# Source: {sourceDevicePath}");
                logWriter.WriteLine($"# Destination: {destPath}");
                logWriter.WriteLine($"# TotalBytes: {totalBytes}");
                logWriter.WriteLine($"# SectorSize: {sectorSize}");
                logWriter.WriteLine($"# VolumeLocked: {volumeLocked}");
            }
            else
            {
                logWriter.WriteLine($"# ResumedUtc: {DateTimeOffset.UtcNow:O} FromOffset={resumeOffset}");
            }

            try
            {
                while (offset < totalBytes)
                {
                    ct.ThrowIfCancellationRequested();

                    var remaining = totalBytes - offset;
                    var toRead = (int)Math.Min((ulong)chunkSize, remaining);

                    // Ensure sector alignment for raw device reads.
                    if (toRead > sectorSize && (toRead % sectorSize) != 0)
                    {
                        toRead -= (int)(toRead % sectorSize);
                    }

                    try
                    {
                        var read = reader.ReadAt(offset, buffer, toRead);
                        if (read <= 0)
                        {
                            break;
                        }

                        destStream.Write(buffer, 0, read);
                        offset += (ulong)read;
                        bytesThisSession += (ulong)read;
                    }
                    catch (IOException ex)
                    {
                        output.Report($"[Imaging] Read error at offset 0x{offset:X} ({ex.Message}). Dropping to sector-by-sector rescue...");

                        var chunkEnd = Math.Min(totalBytes, offset + (ulong)toRead);
                        while (offset < chunkEnd)
                        {
                            ct.ThrowIfCancellationRequested();

                            var sectorLen = (int)Math.Min(sectorSize, chunkEnd - offset);
                            var recovered = TryReadSingleSectorWithRetry(reader, offset, sectorBuffer, sectorLen, out var sectorErr);

                            if (recovered)
                            {
                                destStream.Write(sectorBuffer, 0, sectorLen);
                            }
                            else
                            {
                                Array.Clear(sectorBuffer, 0, sectorLen);
                                destStream.Write(sectorBuffer, 0, sectorLen);

                                badSectorOffsets.Add(offset);
                                var lba = offset / sectorSize;
                                logWriter.WriteLine(
                                    string.Create(
                                        CultureInfo.InvariantCulture,
                                        $"BAD_SECTOR LBA={lba} OffsetBytes={offset} OffsetHex=0x{offset:X} Length={sectorLen} Error={sectorErr}"));
                            }

                            offset += (ulong)sectorLen;
                            bytesThisSession += (ulong)sectorLen;
                        }

                        logWriter.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{CheckpointPrefix} {offset}"));
                        logWriter.Flush();
                    }

                    var pct = totalBytes > 0 ? Math.Min(100.0, (double)offset * 100.0 / totalBytes) : 100.0;
                    percentProgress?.Report(pct);

                    var wholePct = (int)pct;
                    if (wholePct >= lastReportedPercent + 5 || wholePct == 100)
                    {
                        lastReportedPercent = wholePct;
                        var rateText = FormatSpeedAndEta(bytesThisSession, totalBytes - offset, stopwatch.Elapsed);
                        output.Report(
                            $"[Imaging] {wholePct}% ({UsbVolumeInfo.FormatBytes(offset)} / {UsbVolumeInfo.FormatBytes(totalBytes)}) | {rateText} | Bad sectors: {badSectorOffsets.Count}");
                        logWriter.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{CheckpointPrefix} {offset}"));
                        logWriter.Flush();
                    }
                }

                destStream.Flush(flushToDisk: true);
                logWriter.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{CheckpointPrefix} {offset}"));
                logWriter.WriteLine($"# FinishedUtc: {DateTimeOffset.UtcNow:O}");
                logWriter.WriteLine($"# BytesCopied: {offset}");
                logWriter.WriteLine($"# BadSectorCount: {badSectorOffsets.Count}");
                logWriter.Flush();
            }
            catch (OperationCanceledException)
            {
                destStream.Flush(flushToDisk: true);
                logWriter.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{CheckpointPrefix} {offset}"));
                logWriter.WriteLine($"# CancelledUtc: {DateTimeOffset.UtcNow:O}");
                logWriter.Flush();
                throw;
            }

            var completedWithBad = badSectorOffsets.Count > 0;
            var summary = completedWithBad
                ? $"Image completed with {badSectorOffsets.Count} unreadable sector(s) zero-filled and logged to '{logPath}'."
                : $"Clean sector-by-sector image completed ({UsbVolumeInfo.FormatBytes(offset)}).";

            output.Report($"[Imaging] {summary}");

            return new DiskImageResult(
                Succeeded: true,
                CompletedWithBadSectors: completedWithBad,
                TotalBytes: totalBytes,
                BytesCopied: offset,
                BadSectorCount: badSectorOffsets.Count,
                BadSectorOffsets: badSectorOffsets,
                ImagePath: destPath,
                BadSectorLogPath: logPath,
                Summary: summary,
                ResumedFromCheckpoint: resuming,
                VolumeLockedForImaging: volumeLocked);
        }
        finally
        {
            ReleaseVolumeLock(volumeLockHandle, volumeLocked);
        }
    }

    internal static (ulong ResumeOffset, List<ulong> PriorBadSectors) TryReadResumeCheckpoint(
        string logPath,
        string imagePath,
        uint sectorSize,
        ulong expectedTotalBytes)
    {
        var priorBad = new List<ulong>();
        ulong lastOffset = 0;

        try
        {
            var fileLength = (ulong)new FileInfo(imagePath).Length;
            foreach (var raw in File.ReadLines(logPath))
            {
                var line = raw.Trim();
                if (line.StartsWith(CheckpointPrefix, StringComparison.Ordinal))
                {
                    var valuePart = line[CheckpointPrefix.Length..].Trim();
                    if (ulong.TryParse(valuePart, CultureInfo.InvariantCulture, out var parsed))
                    {
                        lastOffset = parsed;
                    }
                }
                else if (line.StartsWith("BAD_SECTOR ", StringComparison.Ordinal))
                {
                    var idx = line.IndexOf("OffsetBytes=", StringComparison.Ordinal);
                    if (idx >= 0)
                    {
                        var tail = line[(idx + "OffsetBytes=".Length)..];
                        var space = tail.IndexOf(' ');
                        var token = space >= 0 ? tail[..space] : tail;
                        if (ulong.TryParse(token, CultureInfo.InvariantCulture, out var badOffset))
                        {
                            priorBad.Add(badOffset);
                        }
                    }
                }
            }

            var capped = Math.Min(Math.Min(lastOffset, fileLength), expectedTotalBytes);
            // Align backward to sector boundary to guarantee clean overwrite alignment.
            var aligned = capped - (capped % sectorSize);
            return (aligned, priorBad);
        }
        catch (IOException)
        {
            return (0, []);
        }
    }

    private static string FormatSpeedAndEta(ulong sessionBytes, ulong remainingBytes, TimeSpan elapsed)
    {
        if (elapsed.TotalSeconds < 0.2 || sessionBytes == 0)
        {
            return "Speed: calculating...";
        }

        var bytesPerSec = sessionBytes / elapsed.TotalSeconds;
        var mbPerSec = bytesPerSec / (1024.0 * 1024.0);
        if (remainingBytes == 0 || bytesPerSec <= 0)
        {
            return $"{mbPerSec:F1} MB/s | ETA: 0s";
        }

        var etaSeconds = remainingBytes / bytesPerSec;
        var eta = TimeSpan.FromSeconds(Math.Min(etaSeconds, 359_999));
        var etaText = eta.TotalHours >= 1
            ? $"{(int)eta.TotalHours}h {eta.Minutes}m"
            : eta.TotalMinutes >= 1
                ? $"{eta.Minutes}m {eta.Seconds}s"
                : $"{Math.Max(1, (int)Math.Ceiling(eta.TotalSeconds))}s";

        return $"{mbPerSec:F1} MB/s | ETA: {etaText}";
    }

    private static (SafeFileHandle? Handle, bool Locked) TryAcquireVolumeLock(string volumeGuid, IProgress<string> output)
    {
        try
        {
            var devicePath = volumeGuid.TrimEnd('\\');
            var handle = File.OpenHandle(
                devicePath,
                FileMode.Open,
                FileAccess.ReadWrite,
                FileShare.ReadWrite);

            if (DeviceIoControl(handle, FsctlLockVolume, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, IntPtr.Zero))
            {
                output.Report("[Imaging] Locked mounted volume (FSCTL_LOCK_VOLUME) to prevent writes during imaging.");
                return (handle, true);
            }

            handle.Dispose();
            output.Report("[Imaging] Volume is currently in use; proceeding with unlocked read-only sector imaging.");
            return (null, false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            output.Report($"[Imaging] Could not acquire exclusive volume lock ({ex.Message}); continuing with read-only imaging.");
            return (null, false);
        }
    }

    private static void ReleaseVolumeLock(SafeFileHandle? handle, bool wasLocked)
    {
        if (handle is null || handle.IsInvalid)
        {
            return;
        }

        try
        {
            if (wasLocked)
            {
                _ = DeviceIoControl(handle, FsctlUnlockVolume, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, IntPtr.Zero);
            }
        }
        finally
        {
            handle.Dispose();
        }
    }

    private static bool TryReadSingleSectorWithRetry(
        IRawBlockReader reader,
        ulong offset,
        byte[] sectorBuffer,
        int length,
        out string? errorMessage)
    {
        errorMessage = null;
        for (var attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                var read = reader.ReadAt(offset, sectorBuffer, length);
                if (read == length)
                {
                    return true;
                }

                errorMessage = $"Short read ({read}/{length} bytes)";
            }
            catch (IOException ex)
            {
                errorMessage = ex.Message;
            }
        }

        return false;
    }

    private static int AlignChunkSize(int requested, uint sectorSize)
    {
        var clamped = Math.Clamp(requested, (int)sectorSize, 16 * 1024 * 1024);
        var remainder = clamped % (int)sectorSize;
        return remainder == 0 ? clamped : clamped - remainder;
    }

    private static void CheckDestinationFreeSpace(string destPath, ulong requiredBytes)
    {
        var root = Path.GetPathRoot(destPath);
        if (string.IsNullOrWhiteSpace(root))
        {
            return;
        }

        try
        {
            var drive = new DriveInfo(root);
            if (drive.IsReady && (ulong)drive.AvailableFreeSpace < requiredBytes)
            {
                throw new IOException(
                    $"Insufficient free space on {root}. Need {UsbVolumeInfo.FormatBytes(requiredBytes)}, available {UsbVolumeInfo.FormatBytes((ulong)drive.AvailableFreeSpace)}.");
            }
        }
        catch (ArgumentException)
        {
        }
    }

    private static SafeHandleBlockReader OpenWin32BlockReader(string devicePath, ulong totalBytes, uint sectorSize)
    {
        SafeFileHandle handle = File.OpenHandle(
            devicePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            FileOptions.SequentialScan);

        return new SafeHandleBlockReader(handle, totalBytes, sectorSize);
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

    private sealed class SafeHandleBlockReader : IRawBlockReader
    {
        private readonly SafeFileHandle _handle;

        public SafeHandleBlockReader(SafeFileHandle handle, ulong totalBytes, uint sectorSize)
        {
            _handle = handle;
            TotalBytes = totalBytes;
            SectorSize = sectorSize;
        }

        public ulong TotalBytes { get; }
        public uint SectorSize { get; }

        public int ReadAt(ulong offset, byte[] buffer, int count)
        {
            if (offset > long.MaxValue)
            {
                throw new IOException("Offset exceeds maximum supported signed 64-bit file offset.");
            }

            return RandomAccess.Read(_handle, buffer.AsSpan(0, count), (long)offset);
        }

        public void Dispose() => _handle.Dispose();
    }
}
