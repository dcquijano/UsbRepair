using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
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
    private const ulong Fat32MaxFileBytes = uint.MaxValue; // 4 GiB - 1
    private const int ErrorInvalidHandle = 6;
    private const int ErrorNotReady = 21;
    private const int ErrorNoSuchDevice = 433;
    private const int ErrorDeviceNotConnected = 1167;
    private const int MaxConsecutiveBadSectorsBeforeDisconnectCheck = 64;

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

        var destPath = InputValidator.ValidateImageDestinationPath(
            request.DestinationImagePath,
            volume.DriveLetter,
            request.AdditionalBlockedDriveLetters);
        var logPath = string.IsNullOrWhiteSpace(request.BadSectorLogPath)
            ? destPath + ".badsectors.log"
            : InputValidator.ValidateImageDestinationPath(
                request.BadSectorLogPath,
                volume.DriveLetter,
                request.AdditionalBlockedDriveLetters);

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
            var (parsedOffset, parsedBad, mismatchReason) = TryReadResumeCheckpoint(
                logPath,
                destPath,
                sectorSize,
                expectedTotalBytes,
                sourceDevicePath,
                volume.DiskUniqueId);

            if (mismatchReason is not null)
            {
                output.Report($"[Imaging] Refusing to resume existing image: {mismatchReason}");
                throw new InvalidOperationException($"Cannot resume existing image '{destPath}': {mismatchReason}");
            }

            if (parsedOffset > 0 && parsedOffset < expectedTotalBytes)
            {
                resumeOffset = parsedOffset;
                priorBadSectors = parsedBad;
                resuming = true;
            }
        }

        CheckDestinationFreeSpace(destPath, expectedTotalBytes, resuming ? expectedTotalBytes - resumeOffset : expectedTotalBytes);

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
            request,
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
        DiskImageRequest request,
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
        var lockedHandles = new List<SafeFileHandle>();
        var volumeLocked = false;
        if (!_useCustomReader)
        {
            var guidsToLock = new List<string>();
            if (InputValidator.IsValidVolumeGuid(volume.VolumeGuid))
            {
                guidsToLock.Add(volume.VolumeGuid!);
            }

            if (request.ImageWholeDisk && request.AdditionalVolumeGuidsToLock is not null)
            {
                foreach (var guid in request.AdditionalVolumeGuidsToLock)
                {
                    if (InputValidator.IsValidVolumeGuid(guid) &&
                        !guidsToLock.Contains(guid, StringComparer.OrdinalIgnoreCase))
                    {
                        guidsToLock.Add(guid);
                    }
                }
            }

            foreach (var guid in guidsToLock)
            {
                var (handle, locked) = TryAcquireVolumeLock(guid, output);
                if (handle is not null && locked)
                {
                    lockedHandles.Add(handle);
                    volumeLocked = true;
                }
            }
        }

        ulong offset = resumeOffset;
        var buffer = new byte[chunkSize];
        var sectorBuffer = new byte[sectorSize];
        var lastReportedPercent = -1;
        var stopwatch = Stopwatch.StartNew();
        ulong bytesThisSession = 0;
        var consecutiveBadSectors = 0;
        var pass1FailedSectors = new List<(ulong Offset, int Length, string? Error)>();
        var recoveredOnSecondPass = 0;
        string? abortReason = null;

        try
        {
            using var reader = _readerFactory(sourceDevicePath, expectedTotalBytes, sectorSize);
            var totalBytes = reader.TotalBytes > 0 ? reader.TotalBytes : expectedTotalBytes;

            using var destStream = new FileStream(
                destPath,
                resuming ? FileMode.OpenOrCreate : FileMode.Create,
                FileAccess.ReadWrite,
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
                logWriter.WriteLine($"# DiskUniqueId: {volume.DiskUniqueId}");
                logWriter.WriteLine($"# SerialNumber: {volume.SerialNumber.Trim()}");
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
                            abortReason = $"Unexpected end-of-stream (0 bytes read) at offset {UsbVolumeInfo.FormatBytes(offset)} of {UsbVolumeInfo.FormatBytes(totalBytes)}. The USB drive may have disconnected.";
                            output.Report($"[Imaging] ERROR: {abortReason}");
                            break;
                        }

                        var unalignedTail = read % (int)sectorSize;
                        if (read < toRead && unalignedTail != 0 && remaining >= sectorSize)
                        {
                            var alignedRead = read - unalignedTail;
                            if (alignedRead > 0)
                            {
                                destStream.Write(buffer, 0, alignedRead);
                                offset += (ulong)alignedRead;
                                bytesThisSession += (ulong)alignedRead;
                            }

                            // Handle the short/unaligned tail via single-sector reads so offsets stay sector-aligned.
                            var tailEnd = Math.Min(totalBytes, offset + sectorSize);
                            var sectorLen = (int)(tailEnd - offset);
                            if (TryReadSingleSectorWithRetry(reader, offset, sectorBuffer, sectorLen, out var tailErr, out var tailFatal))
                            {
                                destStream.Write(sectorBuffer, 0, sectorLen);
                                consecutiveBadSectors = 0;
                            }
                            else if (tailFatal)
                            {
                                abortReason = $"Source device disconnected or became unavailable at offset 0x{offset:X} ({tailErr}).";
                                output.Report($"[Imaging] ERROR: {abortReason}");
                                break;
                            }
                            else
                            {
                                Array.Clear(sectorBuffer, 0, sectorLen);
                                destStream.Write(sectorBuffer, 0, sectorLen);
                                badSectorOffsets.Add(offset);
                                consecutiveBadSectors++;
                                var lba = offset / sectorSize;
                                logWriter.WriteLine(
                                    string.Create(
                                        CultureInfo.InvariantCulture,
                                        $"BAD_SECTOR LBA={lba} OffsetBytes={offset} OffsetHex=0x{offset:X} Length={sectorLen} Error={tailErr}"));
                            }

                            offset += (ulong)sectorLen;
                            bytesThisSession += (ulong)sectorLen;
                        }
                        else
                        {
                            destStream.Write(buffer, 0, read);
                            offset += (ulong)read;
                            bytesThisSession += (ulong)read;
                            consecutiveBadSectors = 0;
                        }
                    }
                    catch (IOException ex)
                    {
                        if (IsDeviceDisconnectException(ex))
                        {
                            abortReason = $"Source device disconnected at offset 0x{offset:X} ({ex.Message}).";
                            output.Report($"[Imaging] ERROR: {abortReason}");
                            break;
                        }

                        output.Report($"[Imaging] Read error at offset 0x{offset:X} ({ex.Message}). Dropping to sector-by-sector rescue...");

                        var chunkEnd = Math.Min(totalBytes, offset + (ulong)toRead);
                        while (offset < chunkEnd)
                        {
                            ct.ThrowIfCancellationRequested();

                            var sectorLen = (int)Math.Min(sectorSize, chunkEnd - offset);
                            var attempts = request.TwoPassRescue ? 1 : 2;
                            var recovered = TryReadSingleSectorWithRetry(reader, offset, sectorBuffer, sectorLen, attempts, out var sectorErr, out var isFatalDisconnect);

                            if (isFatalDisconnect)
                            {
                                abortReason = $"Source device disconnected at offset 0x{offset:X} ({sectorErr}). Aborting to avoid corrupting the bad-sector log.";
                                output.Report($"[Imaging] ERROR: {abortReason}");
                                break;
                            }

                            if (recovered)
                            {
                                destStream.Write(sectorBuffer, 0, sectorLen);
                                consecutiveBadSectors = 0;
                            }
                            else
                            {
                                Array.Clear(sectorBuffer, 0, sectorLen);
                                destStream.Write(sectorBuffer, 0, sectorLen);
                                consecutiveBadSectors++;

                                if (request.TwoPassRescue)
                                {
                                    pass1FailedSectors.Add((offset, sectorLen, sectorErr));
                                }
                                else
                                {
                                    badSectorOffsets.Add(offset);
                                    var lba = offset / sectorSize;
                                    logWriter.WriteLine(
                                        string.Create(
                                            CultureInfo.InvariantCulture,
                                            $"BAD_SECTOR LBA={lba} OffsetBytes={offset} OffsetHex=0x{offset:X} Length={sectorLen} Error={sectorErr}"));
                                }

                                if (consecutiveBadSectors == MaxConsecutiveBadSectorsBeforeDisconnectCheck &&
                                    !string.IsNullOrWhiteSpace(sourceDevicePath) &&
                                    !_useCustomReader &&
                                    !IsDeviceAccessible(sourceDevicePath))
                                {
                                    abortReason = $"Source device '{sourceDevicePath}' is no longer accessible after {consecutiveBadSectors} consecutive read failures.";
                                    output.Report($"[Imaging] ERROR: {abortReason}");
                                    break;
                                }
                            }

                            offset += (ulong)sectorLen;
                            bytesThisSession += (ulong)sectorLen;
                        }

                        logWriter.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{CheckpointPrefix} {offset}"));
                        logWriter.Flush();

                        if (abortReason is not null)
                        {
                            break;
                        }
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

                // Pass 2 (ddrescue-style): retry sectors that failed during the fast pass and patch recoveries in place.
                if (request.TwoPassRescue && pass1FailedSectors.Count > 0 && abortReason is null)
                {
                    output.Report($"[Imaging] Pass 2: Retrying {pass1FailedSectors.Count} unreadable sector(s) with backoff...");
                    foreach (var (retryOffset, retryLen, firstError) in pass1FailedSectors)
                    {
                        ct.ThrowIfCancellationRequested();
                        if (ct.WaitHandle.WaitOne(25))
                        {
                            ct.ThrowIfCancellationRequested();
                        }

                        var recovered = TryReadSingleSectorWithRetry(reader, retryOffset, sectorBuffer, retryLen, maxAttempts: 2, out var retryErr, out var fatal);
                        if (recovered)
                        {
                            destStream.Seek((long)retryOffset, SeekOrigin.Begin);
                            destStream.Write(sectorBuffer, 0, retryLen);
                            recoveredOnSecondPass++;
                            continue;
                        }

                        badSectorOffsets.Add(retryOffset);
                        var lba = retryOffset / sectorSize;
                        logWriter.WriteLine(
                            string.Create(
                                CultureInfo.InvariantCulture,
                                $"BAD_SECTOR LBA={lba} OffsetBytes={retryOffset} OffsetHex=0x{retryOffset:X} Length={retryLen} Error={retryErr ?? firstError}"));

                        if (fatal)
                        {
                            abortReason = $"Source device disconnected during pass 2 at offset 0x{retryOffset:X} ({retryErr}).";
                            output.Report($"[Imaging] ERROR: {abortReason}");
                            break;
                        }
                    }

                    output.Report($"[Imaging] Pass 2 complete: recovered {recoveredOnSecondPass} sector(s); {badSectorOffsets.Count} remain unreadable.");
                }
                else if (request.TwoPassRescue && pass1FailedSectors.Count > 0)
                {
                    foreach (var (failOffset, failLen, failErr) in pass1FailedSectors)
                    {
                        badSectorOffsets.Add(failOffset);
                        var lba = failOffset / sectorSize;
                        logWriter.WriteLine(
                            string.Create(
                                CultureInfo.InvariantCulture,
                                $"BAD_SECTOR LBA={lba} OffsetBytes={failOffset} OffsetHex=0x{failOffset:X} Length={failLen} Error={failErr}"));
                    }
                }

                destStream.Flush(flushToDisk: true);

                string? imageSha256Hex = null;
                var isComplete = abortReason is null && offset == totalBytes;
                if (request.ComputeSha256AfterCompletion && isComplete)
                {
                    output.Report("[Imaging] Computing SHA-256 checksum of completed image...");
                    destStream.Seek(0, SeekOrigin.Begin);
                    imageSha256Hex = Convert.ToHexString(SHA256.HashData(destStream)).ToLowerInvariant();
                    logWriter.WriteLine($"# ImageSha256: {imageSha256Hex}");
                    output.Report($"[Imaging] Image SHA-256: {imageSha256Hex}");
                }

                logWriter.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{CheckpointPrefix} {offset}"));
                logWriter.WriteLine($"# FinishedUtc: {DateTimeOffset.UtcNow:O}");
                logWriter.WriteLine($"# BytesCopied: {offset}");
                logWriter.WriteLine($"# BadSectorCount: {badSectorOffsets.Count}");
                if (recoveredOnSecondPass > 0)
                {
                    logWriter.WriteLine($"# RecoveredOnSecondPass: {recoveredOnSecondPass}");
                }

                if (abortReason is not null)
                {
                    logWriter.WriteLine($"# IncompleteReason: {abortReason}");
                }

                logWriter.Flush();

                var completedWithBad = badSectorOffsets.Count > 0;
                string summary;
                if (!isComplete)
                {
                    var detail = abortReason ?? $"Copied {UsbVolumeInfo.FormatBytes(offset)} of {UsbVolumeInfo.FormatBytes(totalBytes)}.";
                    summary = $"INCOMPLETE IMAGE — DO NOT wipe or format the drive yet! {detail} Resume after reconnecting the device.";
                }
                else if (completedWithBad)
                {
                    var retryNote = recoveredOnSecondPass > 0 ? $" ({recoveredOnSecondPass} recovered on pass 2)" : string.Empty;
                    summary = $"Image completed with {badSectorOffsets.Count} unreadable sector(s){retryNote} zero-filled and logged to '{logPath}'.";
                }
                else
                {
                    var retryNote = recoveredOnSecondPass > 0 ? $" ({recoveredOnSecondPass} recovered on pass 2)" : string.Empty;
                    summary = $"Clean sector-by-sector image completed ({UsbVolumeInfo.FormatBytes(offset)}){retryNote}.";
                }

                output.Report($"[Imaging] {summary}");

                return new DiskImageResult(
                    Succeeded: isComplete,
                    CompletedWithBadSectors: completedWithBad,
                    TotalBytes: totalBytes,
                    BytesCopied: offset,
                    BadSectorCount: badSectorOffsets.Count,
                    BadSectorOffsets: badSectorOffsets,
                    ImagePath: destPath,
                    BadSectorLogPath: logPath,
                    Summary: summary,
                    ResumedFromCheckpoint: resuming,
                    VolumeLockedForImaging: volumeLocked,
                    ImageSha256Hex: imageSha256Hex,
                    RecoveredOnSecondPassCount: recoveredOnSecondPass);
            }
            catch (OperationCanceledException)
            {
                destStream.Flush(flushToDisk: true);
                logWriter.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{CheckpointPrefix} {offset}"));
                logWriter.WriteLine($"# CancelledUtc: {DateTimeOffset.UtcNow:O}");
                logWriter.Flush();
                throw;
            }
        }
        finally
        {
            foreach (var handle in lockedHandles)
            {
                ReleaseVolumeLock(handle, wasLocked: true);
            }
        }
    }

    internal static (ulong ResumeOffset, List<ulong> PriorBadSectors, string? MismatchReason) TryReadResumeCheckpoint(
        string logPath,
        string imagePath,
        uint sectorSize,
        ulong expectedTotalBytes,
        string? expectedSourcePath = null,
        string? expectedDiskUniqueId = null)
    {
        var priorBad = new List<ulong>();
        ulong lastOffset = 0;
        string? recordedSource = null;
        string? recordedDiskUniqueId = null;
        ulong? recordedTotalBytes = null;
        uint? recordedSectorSize = null;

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
                else if (line.StartsWith("# Source:", StringComparison.Ordinal))
                {
                    recordedSource = line["# Source:".Length..].Trim();
                }
                else if (line.StartsWith("# DiskUniqueId:", StringComparison.Ordinal))
                {
                    recordedDiskUniqueId = line["# DiskUniqueId:".Length..].Trim();
                }
                else if (line.StartsWith("# TotalBytes:", StringComparison.Ordinal))
                {
                    if (ulong.TryParse(line["# TotalBytes:".Length..].Trim(), CultureInfo.InvariantCulture, out var tb))
                    {
                        recordedTotalBytes = tb;
                    }
                }
                else if (line.StartsWith("# SectorSize:", StringComparison.Ordinal))
                {
                    if (uint.TryParse(line["# SectorSize:".Length..].Trim(), CultureInfo.InvariantCulture, out var ss))
                    {
                        recordedSectorSize = ss;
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

            if (recordedSource is null || recordedTotalBytes is null || recordedSectorSize is null)
            {
                return (0, [], "Existing bad-sector log is missing required header metadata (# Source, # TotalBytes, # SectorSize). Start a fresh image to avoid mixing drives.");
            }

            if (!string.IsNullOrWhiteSpace(expectedSourcePath) &&
                !string.Equals(recordedSource, expectedSourcePath, StringComparison.OrdinalIgnoreCase))
            {
                return (0, [], $"Source mismatch (log='{recordedSource}', current='{expectedSourcePath}').");
            }

            if (!string.IsNullOrWhiteSpace(expectedDiskUniqueId) &&
                !string.IsNullOrWhiteSpace(recordedDiskUniqueId) &&
                !string.Equals(recordedDiskUniqueId, expectedDiskUniqueId, StringComparison.OrdinalIgnoreCase))
            {
                return (0, [], $"DiskUniqueId mismatch (log='{recordedDiskUniqueId}', current='{expectedDiskUniqueId}').");
            }

            if (recordedTotalBytes.Value != expectedTotalBytes)
            {
                return (0, [], $"TotalBytes mismatch (log={recordedTotalBytes.Value}, current={expectedTotalBytes}).");
            }

            if (recordedSectorSize.Value != sectorSize)
            {
                return (0, [], $"SectorSize mismatch (log={recordedSectorSize.Value}, current={sectorSize}).");
            }

            var capped = Math.Min(Math.Min(lastOffset, fileLength), expectedTotalBytes);
            // Align backward to sector boundary to guarantee clean overwrite alignment.
            var aligned = capped - (capped % sectorSize);
            return (aligned, priorBad, null);
        }
        catch (IOException)
        {
            return (0, [], null);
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
        out string? errorMessage,
        out bool isFatalDisconnect) =>
        TryReadSingleSectorWithRetry(reader, offset, sectorBuffer, length, maxAttempts: 2, out errorMessage, out isFatalDisconnect);

    private static bool TryReadSingleSectorWithRetry(
        IRawBlockReader reader,
        ulong offset,
        byte[] sectorBuffer,
        int length,
        int maxAttempts,
        out string? errorMessage,
        out bool isFatalDisconnect)
    {
        errorMessage = null;
        isFatalDisconnect = false;
        var tries = Math.Max(1, maxAttempts);
        for (var attempt = 0; attempt < tries; attempt++)
        {
            try
            {
                var read = reader.ReadAt(offset, sectorBuffer, length);
                if (read == length)
                {
                    return true;
                }

                if (read <= 0)
                {
                    errorMessage = "Device returned 0 bytes (possible disconnect).";
                    isFatalDisconnect = true;
                    return false;
                }

                errorMessage = $"Short read ({read}/{length} bytes)";
            }
            catch (IOException ex)
            {
                errorMessage = ex.Message;
                if (IsDeviceDisconnectException(ex))
                {
                    isFatalDisconnect = true;
                    return false;
                }
            }
        }

        return false;
    }

    private static bool IsDeviceDisconnectException(IOException ex)
    {
        var win32Code = ex.HResult & 0xFFFF;
        return win32Code is ErrorDeviceNotConnected or ErrorNotReady or ErrorNoSuchDevice or ErrorInvalidHandle;
    }

    private static bool IsDeviceAccessible(string devicePath)
    {
        try
        {
            using var handle = File.OpenHandle(devicePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return !handle.IsInvalid;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static int AlignChunkSize(int requested, uint sectorSize)
    {
        var clamped = Math.Clamp(requested, (int)sectorSize, 16 * 1024 * 1024);
        var remainder = clamped % (int)sectorSize;
        return remainder == 0 ? clamped : clamped - remainder;
    }

    private static void CheckDestinationFreeSpace(string destPath, ulong totalImageBytes, ulong requiredFreeBytes)
    {
        var root = Path.GetPathRoot(destPath);
        if (string.IsNullOrWhiteSpace(root))
        {
            return;
        }

        try
        {
            var drive = new DriveInfo(root);
            if (!drive.IsReady)
            {
                return;
            }

            if (totalImageBytes > Fat32MaxFileBytes &&
                string.Equals(drive.DriveFormat, "FAT32", StringComparison.OrdinalIgnoreCase))
            {
                throw new IOException(
                    $"Destination drive {root} is formatted as FAT32, which cannot store a single file larger than 4 GB (image size: {UsbVolumeInfo.FormatBytes(totalImageBytes)}). Save the image to an exFAT or NTFS drive instead.");
            }

            if ((ulong)drive.AvailableFreeSpace < requiredFreeBytes)
            {
                throw new IOException(
                    $"Insufficient free space on {root}. Need {UsbVolumeInfo.FormatBytes(requiredFreeBytes)}, available {UsbVolumeInfo.FormatBytes((ulong)drive.AvailableFreeSpace)}.");
            }
        }
        catch (Exception ex) when (ex is ArgumentException or UnauthorizedAccessException or DriveNotFoundException)
        {
            // Non-drive paths or inaccessible DriveInfo; let FileStream surface any concrete write error.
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
