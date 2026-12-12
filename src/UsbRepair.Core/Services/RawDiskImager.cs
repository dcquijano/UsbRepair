using System.Globalization;
using System.Text;
using Microsoft.Win32.SafeHandles;
using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;
using UsbRepair.Core.Validation;

namespace UsbRepair.Core.Services;

/// <summary>
/// Abstraction over raw block/sector reading so bad-sector handling can be exhaustively unit-tested.
/// </summary>
public interface IRawBlockReader : IDisposable
{
    ulong TotalBytes { get; }
    uint SectorSize { get; }

    /// <summary>
    /// Reads up to <paramref name="buffer"/> bytes starting at <paramref name="offset"/>.
    /// Throws <see cref="IOException"/> on hardware/CRC read error.
    /// </summary>
    int ReadAt(ulong offset, byte[] buffer, int count);
}

/// <summary>
/// Sector-by-sector raw disk/volume imager designed for failing USB media.
/// Reads in fast chunks (default 1 MiB); on any I/O error, drops down to single-sector reads,
/// retries once, zero-fills unreadable sectors so offsets stay aligned, and writes a bad-sector log.
/// </summary>
public sealed class RawDiskImager : IDiskImager
{
    private readonly Func<string, ulong, uint, IRawBlockReader> _readerFactory;

    public RawDiskImager(Func<string, ulong, uint, IRawBlockReader>? readerFactory = null)
    {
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

        CheckDestinationFreeSpace(destPath, expectedTotalBytes);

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
        output.Report($"[Imaging] Writing image to '{destPath}'...");

        return await Task.Run(() => CopyWithBadSectorRecovery(
            sourceDevicePath,
            expectedTotalBytes,
            sectorSize,
            alignedChunkSize,
            destPath,
            logPath,
            output,
            percentProgress,
            ct), ct).ConfigureAwait(false);
    }

    private DiskImageResult CopyWithBadSectorRecovery(
        string sourceDevicePath,
        ulong expectedTotalBytes,
        uint sectorSize,
        int chunkSize,
        string destPath,
        string logPath,
        IProgress<string> output,
        IProgress<double>? percentProgress,
        CancellationToken ct)
    {
        var badSectorOffsets = new List<ulong>();
        ulong offset = 0;
        var buffer = new byte[chunkSize];
        var sectorBuffer = new byte[sectorSize];
        var lastReportedPercent = -1;

        using var reader = _readerFactory(sourceDevicePath, expectedTotalBytes, sectorSize);
        var totalBytes = reader.TotalBytes > 0 ? reader.TotalBytes : expectedTotalBytes;

        using var destStream = new FileStream(
            destPath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            bufferSize: Math.Min(chunkSize, 1024 * 1024),
            FileOptions.SequentialScan);

        using var logWriter = new StreamWriter(logPath, append: false, Encoding.UTF8);
        logWriter.WriteLine($"# UsbRepair Disk Image Bad-Sector Log");
        logWriter.WriteLine($"# StartedUtc: {DateTimeOffset.UtcNow:O}");
        logWriter.WriteLine($"# Source: {sourceDevicePath}");
        logWriter.WriteLine($"# Destination: {destPath}");
        logWriter.WriteLine($"# TotalBytes: {totalBytes}");
        logWriter.WriteLine($"# SectorSize: {sectorSize}");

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
                }

                logWriter.Flush();
            }

            var pct = totalBytes > 0 ? Math.Min(100.0, (double)offset * 100.0 / totalBytes) : 100.0;
            percentProgress?.Report(pct);

            var wholePct = (int)pct;
            if (wholePct >= lastReportedPercent + 5 || wholePct == 100)
            {
                lastReportedPercent = wholePct;
                output.Report(
                    $"[Imaging] {wholePct}% ({UsbVolumeInfo.FormatBytes(offset)} / {UsbVolumeInfo.FormatBytes(totalBytes)}) | Bad sectors: {badSectorOffsets.Count}");
            }
        }

        destStream.Flush(flushToDisk: true);

        logWriter.WriteLine($"# FinishedUtc: {DateTimeOffset.UtcNow:O}");
        logWriter.WriteLine($"# BytesCopied: {offset}");
        logWriter.WriteLine($"# BadSectorCount: {badSectorOffsets.Count}");
        logWriter.Flush();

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
            Summary: summary);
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
            // UNC or non-drive-letter path; skip local DriveInfo check.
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
