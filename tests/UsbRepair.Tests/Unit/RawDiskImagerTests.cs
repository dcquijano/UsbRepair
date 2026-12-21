using UsbRepair.Core.Models;
using UsbRepair.Core.Services;
using UsbRepair.Tests.Fakes;

namespace UsbRepair.Tests.Unit;

public sealed class RawDiskImagerTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"UsbRepair_ImageTest_{Guid.NewGuid():N}");

    public RawDiskImagerTests()
    {
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public async Task CreateImageAsync_SkipsAndZeroFillsBadSectorsWhileRecoveringHealthySectors()
    {
        const uint sectorSize = 512;
        const int sectorCount = 128; // 64 KiB
        var sourceData = new byte[sectorSize * sectorCount];
        for (var s = 0; s < sectorCount; s++)
        {
            Array.Fill(sourceData, (byte)((s % 250) + 1), s * (int)sectorSize, (int)sectorSize);
        }

        var badLbas = new HashSet<ulong> { 17, 83 };
        var imager = new RawDiskImager((_, _, _) => new FaultyInMemoryBlockReader(sourceData, sectorSize, badLbas));

        var usb = TestVolumes.SafeUsbFlash(driveLetter: 'E', sizeBytes: (ulong)sourceData.Length);
        var imagePath = Path.Combine(_tempDir, "rescue.img");
        var logPath = Path.Combine(_tempDir, "rescue.badsectors.log");

        var log = new SyncProgress<string>();
        var pct = new SyncProgress<double>();

        var result = await imager.CreateImageAsync(
            usb,
            new DiskImageRequest(usb.ToIdentity(), imagePath, logPath, ChunkSizeBytes: 8192, ImageWholeDisk: true),
            log,
            pct,
            CancellationToken.None);

        Assert.True(result.Succeeded);
        Assert.True(result.CompletedWithBadSectors);
        Assert.Equal((ulong)sourceData.Length, result.BytesCopied);
        Assert.Equal(2, result.BadSectorCount);
        Assert.Equal([17UL * sectorSize, 83UL * sectorSize], result.BadSectorOffsets);

        var written = await File.ReadAllBytesAsync(imagePath);
        Assert.Equal(sourceData.Length, written.Length);

        for (var s = 0; s < sectorCount; s++)
        {
            var slice = written.AsSpan(s * (int)sectorSize, (int)sectorSize);
            if (badLbas.Contains((ulong)s))
            {
                Assert.True(slice.ToArray().All(b => b == 0), $"Bad sector {s} should be zero-filled.");
            }
            else
            {
                var expectedByte = (byte)((s % 250) + 1);
                Assert.True(slice.ToArray().All(b => b == expectedByte), $"Healthy sector {s} should be recovered intact.");
            }
        }

        var badSectorLog = await File.ReadAllTextAsync(logPath);
        Assert.Contains("BAD_SECTOR LBA=17 ", badSectorLog, StringComparison.Ordinal);
        Assert.Contains("BAD_SECTOR LBA=83 ", badSectorLog, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CreateImageAsync_ResumesFromCheckpointAfterCancellation()
    {
        const uint sectorSize = 512;
        const int sectorCount = 128; // 64 KiB
        var sourceData = new byte[sectorSize * sectorCount];
        for (var s = 0; s < sectorCount; s++)
        {
            Array.Fill(sourceData, (byte)((s % 200) + 10), s * (int)sectorSize, (int)sectorSize);
        }

        var usb = TestVolumes.SafeUsbFlash(driveLetter: 'E', sizeBytes: (ulong)sourceData.Length);
        var imagePath = Path.Combine(_tempDir, "resume.img");
        var logPath = Path.Combine(_tempDir, "resume.img.badsectors.log");

        // Write a partial image (first 32 KiB) + checkpoint log with matching header metadata.
        await File.WriteAllBytesAsync(imagePath, sourceData[..(64 * (int)sectorSize)]);
        await File.WriteAllTextAsync(
            logPath,
            $"# UsbRepair Disk Image Bad-Sector Log\n# Source: {usb.ToIdentity().PhysicalDrivePath}\n# DiskUniqueId: {usb.DiskUniqueId}\n# TotalBytes: {sourceData.Length}\n# SectorSize: {sectorSize}\n# LastCompletedOffset: 32768\n");

        var readerCalls = new List<ulong>();
        var imager = new RawDiskImager((_, _, _) => new TrackingBlockReader(sourceData, sectorSize, readerCalls));

        var result = await imager.CreateImageAsync(
            usb,
            new DiskImageRequest(usb.ToIdentity(), imagePath, logPath, ChunkSizeBytes: 8192, ImageWholeDisk: true, ResumeFromExisting: true),
            new SyncProgress<string>(),
            new SyncProgress<double>(),
            CancellationToken.None);

        Assert.True(result.Succeeded);
        Assert.True(result.ResumedFromCheckpoint);
        Assert.Equal((ulong)sourceData.Length, result.BytesCopied);
        Assert.Equal(32768UL, readerCalls[0]); // Started strictly at the checkpoint, not byte 0!

        var finalBytes = await File.ReadAllBytesAsync(imagePath);
        Assert.Equal(sourceData, finalBytes);
    }

    [Fact]
    public async Task CreateImageAsync_FailsWhenSourceReturnsZeroBytesEarly()
    {
        const uint sectorSize = 512;
        var sourceData = new byte[sectorSize * 32]; // 16 KiB
        var usb = TestVolumes.SafeUsbFlash(driveLetter: 'E', sizeBytes: (ulong)sourceData.Length);
        var imagePath = Path.Combine(_tempDir, "partial.img");
        var logPath = Path.Combine(_tempDir, "partial.img.badsectors.log");

        var imager = new RawDiskImager((_, _, _) => new EarlyEofBlockReader((ulong)sourceData.Length, sectorSize, eofAtOffset: sectorSize * 8));

        var result = await imager.CreateImageAsync(
            usb,
            new DiskImageRequest(usb.ToIdentity(), imagePath, logPath, ChunkSizeBytes: 4096, ImageWholeDisk: true),
            new SyncProgress<string>(),
            new SyncProgress<double>(),
            CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Equal(sectorSize * 8, result.BytesCopied);
        Assert.Contains("INCOMPLETE IMAGE", result.Summary, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CreateImageAsync_RejectsResumeWhenLogSourceOrSizeDoesNotMatch()
    {
        const uint sectorSize = 512;
        var sourceData = new byte[sectorSize * 32];
        var usb = TestVolumes.SafeUsbFlash(driveLetter: 'E', sizeBytes: (ulong)sourceData.Length);
        var imagePath = Path.Combine(_tempDir, "mismatch.img");
        var logPath = Path.Combine(_tempDir, "mismatch.img.badsectors.log");

        await File.WriteAllBytesAsync(imagePath, new byte[4096]);
        await File.WriteAllTextAsync(
            logPath,
            $"# UsbRepair Disk Image Bad-Sector Log\n# Source: \\\\.\\PhysicalDrive9\n# DiskUniqueId: DIFFERENT-DISK\n# TotalBytes: {sourceData.Length}\n# SectorSize: {sectorSize}\n# LastCompletedOffset: 4096\n");

        var imager = new RawDiskImager((_, _, _) => new TrackingBlockReader(sourceData, sectorSize, []));

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            imager.CreateImageAsync(
                usb,
                new DiskImageRequest(usb.ToIdentity(), imagePath, logPath, ChunkSizeBytes: 4096, ImageWholeDisk: true, ResumeFromExisting: true),
                new SyncProgress<string>(),
                new SyncProgress<double>(),
                CancellationToken.None));
    }

    [Fact]
    public async Task CreateImageAsync_HandlesUnalignedShortReadsWithoutDriftingAlignment()
    {
        const uint sectorSize = 512;
        var sourceData = new byte[sectorSize * 16]; // 8 KiB
        for (var s = 0; s < 16; s++)
        {
            Array.Fill(sourceData, (byte)(s + 1), s * (int)sectorSize, (int)sectorSize);
        }

        var usb = TestVolumes.SafeUsbFlash(driveLetter: 'E', sizeBytes: (ulong)sourceData.Length);
        var imagePath = Path.Combine(_tempDir, "shortread.img");
        var logPath = Path.Combine(_tempDir, "shortread.img.badsectors.log");

        var seenOffsets = new List<ulong>();
        var imager = new RawDiskImager((_, _, _) => new ShortReadBlockReader(sourceData, sectorSize, seenOffsets));

        var result = await imager.CreateImageAsync(
            usb,
            new DiskImageRequest(usb.ToIdentity(), imagePath, logPath, ChunkSizeBytes: 4096, ImageWholeDisk: true),
            new SyncProgress<string>(),
            new SyncProgress<double>(),
            CancellationToken.None);

        Assert.True(result.Succeeded, result.Summary);
        Assert.Equal(sourceData, await File.ReadAllBytesAsync(imagePath));
        Assert.All(seenOffsets, off => Assert.Equal(0UL, off % sectorSize));
    }

    [Fact]
    public async Task CreateImageAsync_TwoPassRescueRecoversTransientSectorAndComputesSha256()
    {
        const uint sectorSize = 512;
        var sourceData = new byte[sectorSize * 16]; // 8 KiB
        for (var s = 0; s < 16; s++)
        {
            Array.Fill(sourceData, (byte)(s + 20), s * (int)sectorSize, (int)sectorSize);
        }

        var usb = TestVolumes.SafeUsbFlash(driveLetter: 'E', sizeBytes: (ulong)sourceData.Length);
        var imagePath = Path.Combine(_tempDir, "twopass.img");
        var logPath = Path.Combine(_tempDir, "twopass.img.badsectors.log");

        var imager = new RawDiskImager((_, _, _) => new TransientBadSectorReader(sourceData, sectorSize, transientLba: 5));

        var result = await imager.CreateImageAsync(
            usb,
            new DiskImageRequest(
                usb.ToIdentity(),
                imagePath,
                logPath,
                ChunkSizeBytes: 4096,
                ImageWholeDisk: true,
                TwoPassRescue: true,
                ComputeSha256AfterCompletion: true),
            new SyncProgress<string>(),
            new SyncProgress<double>(),
            CancellationToken.None);

        Assert.True(result.Succeeded, result.Summary);
        Assert.Equal(0, result.BadSectorCount);
        Assert.Equal(1, result.RecoveredOnSecondPassCount);
        Assert.Equal(sourceData, await File.ReadAllBytesAsync(imagePath));

        var expectedSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(sourceData)).ToLowerInvariant();
        Assert.Equal(expectedSha, result.ImageSha256Hex);
        Assert.Contains($"# ImageSha256: {expectedSha}", await File.ReadAllTextAsync(logPath), StringComparison.Ordinal);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch (IOException)
        {
        }
    }

    private sealed class FaultyInMemoryBlockReader : IRawBlockReader
    {
        private readonly byte[] _data;
        private readonly HashSet<ulong> _badLbas;

        public FaultyInMemoryBlockReader(byte[] data, uint sectorSize, HashSet<ulong> badLbas)
        {
            _data = data;
            SectorSize = sectorSize;
            _badLbas = badLbas;
        }

        public ulong TotalBytes => (ulong)_data.Length;
        public uint SectorSize { get; }

        public int ReadAt(ulong offset, byte[] buffer, int count)
        {
            var startLba = offset / SectorSize;
            var endLba = (offset + (ulong)count - 1) / SectorSize;
            for (var lba = startLba; lba <= endLba; lba++)
            {
                if (_badLbas.Contains(lba))
                {
                    throw new IOException($"Simulated CRC data error at LBA {lba}");
                }
            }

            var available = Math.Min(count, _data.Length - (int)offset);
            Buffer.BlockCopy(_data, (int)offset, buffer, 0, available);
            return available;
        }

        public void Dispose()
        {
        }
    }

    private sealed class TrackingBlockReader(byte[] data, uint sectorSize, List<ulong> offsetsRead) : IRawBlockReader
    {
        public ulong TotalBytes => (ulong)data.Length;
        public uint SectorSize => sectorSize;

        public int ReadAt(ulong offset, byte[] buffer, int count)
        {
            offsetsRead.Add(offset);
            var available = Math.Min(count, data.Length - (int)offset);
            Buffer.BlockCopy(data, (int)offset, buffer, 0, available);
            return available;
        }

        public void Dispose()
        {
        }
    }

    private sealed class EarlyEofBlockReader(ulong totalBytes, uint sectorSize, ulong eofAtOffset) : IRawBlockReader
    {
        public ulong TotalBytes => totalBytes;
        public uint SectorSize => sectorSize;

        public int ReadAt(ulong offset, byte[] buffer, int count)
        {
            if (offset >= eofAtOffset)
            {
                return 0;
            }

            var toReturn = (int)Math.Min((ulong)count, eofAtOffset - offset);
            Array.Fill(buffer, (byte)0xAB, 0, toReturn);
            return toReturn;
        }

        public void Dispose()
        {
        }
    }

    private sealed class ShortReadBlockReader(byte[] data, uint sectorSize, List<ulong> offsets) : IRawBlockReader
    {
        private bool _didShortRead;

        public ulong TotalBytes => (ulong)data.Length;
        public uint SectorSize => sectorSize;

        public int ReadAt(ulong offset, byte[] buffer, int count)
        {
            offsets.Add(offset);
            var available = Math.Min(count, data.Length - (int)offset);
            if (!_didShortRead && offset == 0 && available >= 1024)
            {
                _didShortRead = true;
                available = 700; // Intentionally unaligned short read
            }

            Buffer.BlockCopy(data, (int)offset, buffer, 0, available);
            return available;
        }

        public void Dispose()
        {
        }
    }

    private sealed class TransientBadSectorReader(byte[] data, uint sectorSize, ulong transientLba) : IRawBlockReader
    {
        private int _lbaFailuresRemaining = 2; // Fail chunk read + pass 1 single-sector read, succeed on pass 2!

        public ulong TotalBytes => (ulong)data.Length;
        public uint SectorSize => sectorSize;

        public int ReadAt(ulong offset, byte[] buffer, int count)
        {
            var startLba = offset / sectorSize;
            var endLba = (offset + (ulong)count - 1) / sectorSize;
            if (_lbaFailuresRemaining > 0 && transientLba >= startLba && transientLba <= endLba)
            {
                _lbaFailuresRemaining--;
                throw new IOException($"Transient read error at LBA {transientLba}");
            }

            var available = Math.Min(count, data.Length - (int)offset);
            Buffer.BlockCopy(data, (int)offset, buffer, 0, available);
            return available;
        }

        public void Dispose()
        {
        }
    }
}
