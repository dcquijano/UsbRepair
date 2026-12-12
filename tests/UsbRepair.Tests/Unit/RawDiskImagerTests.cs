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

        // Write a partial image (first 32 KiB) + checkpoint log simulating an interrupted run.
        await File.WriteAllBytesAsync(imagePath, sourceData[..(64 * (int)sectorSize)]);
        await File.WriteAllTextAsync(logPath, "# UsbRepair Disk Image Bad-Sector Log\n# LastCompletedOffset: 32768\n");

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
}
