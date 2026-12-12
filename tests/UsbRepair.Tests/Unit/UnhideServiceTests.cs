using UsbRepair.Core.Services;
using UsbRepair.Tests.Fakes;

namespace UsbRepair.Tests.Unit;

public sealed class UnhideServiceTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), $"UsbRepair_UnhideTest_{Guid.NewGuid():N}");

    public UnhideServiceTests()
    {
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public async Task BuildPreviewAndApply_SkipsProtectedSystemFoldersAndFlagsShortcutVirus()
    {
        // Protected OS folders (MUST be skipped and keep Hidden+System attributes)
        var sviDir = Path.Combine(_tempRoot, "System Volume Information");
        var recycleDir = Path.Combine(_tempRoot, "$RECYCLE.BIN");
        Directory.CreateDirectory(sviDir);
        Directory.CreateDirectory(recycleDir);
        var sviFile = Path.Combine(sviDir, "IndexerVolumeGuid");
        var recycleFile = Path.Combine(recycleDir, "deleted.dat");
        await File.WriteAllTextAsync(sviFile, "os");
        await File.WriteAllTextAsync(recycleFile, "bin");
        File.SetAttributes(sviDir, FileAttributes.Directory | FileAttributes.Hidden | FileAttributes.System);
        File.SetAttributes(sviFile, FileAttributes.Hidden | FileAttributes.System);
        File.SetAttributes(recycleDir, FileAttributes.Directory | FileAttributes.Hidden | FileAttributes.System);
        File.SetAttributes(recycleFile, FileAttributes.Hidden | FileAttributes.System);

        // User data hidden by shortcut virus + suspicious .lnk clone
        var photosDir = Path.Combine(_tempRoot, "Photos");
        Directory.CreateDirectory(photosDir);
        var nestedPhoto = Path.Combine(photosDir, "vacation.jpg");
        await File.WriteAllTextAsync(nestedPhoto, "img");
        await File.WriteAllTextAsync(Path.Combine(_tempRoot, "Photos.lnk"), "fake-shortcut");
        File.SetAttributes(photosDir, FileAttributes.Directory | FileAttributes.Hidden | FileAttributes.System);
        File.SetAttributes(nestedPhoto, FileAttributes.Hidden | FileAttributes.System);

        var normalFile = Path.Combine(_tempRoot, "readme.txt");
        await File.WriteAllTextAsync(normalFile, "ok");

        var log = new SyncProgress<string>();
        var identity = TestVolumes.SafeUsbFlash().ToIdentity();

        var plan = UnhideService.BuildPreviewCore(identity, _tempRoot, log, CancellationToken.None);

        Assert.Equal(2, plan.ItemsToUnhide.Count);
        Assert.Contains(plan.ItemsToUnhide, i => i.RelativePath == "Photos" && i.HasSuspiciousShortcutSibling);
        Assert.Contains(plan.ItemsToUnhide, i => i.RelativePath == Path.Combine("Photos", "vacation.jpg"));
        Assert.DoesNotContain(plan.ItemsToUnhide, i => i.RelativePath.Contains("System Volume Information", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(plan.ItemsToUnhide, i => i.RelativePath.Contains("$RECYCLE.BIN", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(plan.SuspiciousShortcuts, s => s.EndsWith("Photos.lnk", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(2, plan.SkippedProtectedPaths.Count);

        var service = new UnhideService();
        var applyResult = await service.ApplyUnhideAsync(plan, deleteFlaggedShortcuts: true, log, CancellationToken.None);

        Assert.Equal(2, applyResult.ModifiedCount);
        Assert.Equal(1, applyResult.DeletedShortcutsCount);
        Assert.Equal(0, applyResult.FailedCount);
        Assert.False(File.Exists(Path.Combine(_tempRoot, "Photos.lnk")));

        // User items are unhidden
        Assert.Equal((FileAttributes)0, File.GetAttributes(photosDir) & (FileAttributes.Hidden | FileAttributes.System));
        Assert.Equal((FileAttributes)0, File.GetAttributes(nestedPhoto) & (FileAttributes.Hidden | FileAttributes.System));

        // Protected OS folders and their contents remain untouched!
        Assert.True((File.GetAttributes(sviDir) & FileAttributes.System) != 0);
        Assert.True((File.GetAttributes(sviFile) & FileAttributes.Hidden) != 0);
        Assert.True((File.GetAttributes(recycleDir) & FileAttributes.System) != 0);
        Assert.True((File.GetAttributes(recycleFile) & FileAttributes.Hidden) != 0);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                foreach (var entry in Directory.EnumerateFileSystemEntries(_tempRoot, "*", SearchOption.AllDirectories))
                {
                    File.SetAttributes(entry, FileAttributes.Normal);
                }

                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
