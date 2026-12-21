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

    [Fact]
    public void BuildPreview_FlagsSubfolderSuspiciousShortcutAndIgnoresBenignShellLink()
    {
        var subDir = Path.Combine(_tempRoot, "Nested");
        Directory.CreateDirectory(subDir);

        var hiddenDoc = Path.Combine(subDir, "Report.docx");
        File.WriteAllText(hiddenDoc, "data");
        File.SetAttributes(hiddenDoc, FileAttributes.Hidden | FileAttributes.System);

        // Valid Shell Link magic header (0x4C 0x00 0x00 0x00) with suspicious cmd.exe target -> MUST be flagged
        var badLnk = Path.Combine(subDir, "Report.lnk");
        var badBytes = new byte[64];
        badBytes[0] = 0x4C;
        System.Text.Encoding.ASCII.GetBytes("cmd.exe /c start").CopyTo(badBytes, 8);
        File.WriteAllBytes(badLnk, badBytes);

        var hiddenBenign = Path.Combine(subDir, "Benign.docx");
        File.WriteAllText(hiddenBenign, "data");
        File.SetAttributes(hiddenBenign, FileAttributes.Hidden);

        // Valid Shell Link header with benign target -> NOT flagged
        var goodLnk = Path.Combine(subDir, "Benign.lnk");
        var goodBytes = new byte[64];
        goodBytes[0] = 0x4C;
        System.Text.Encoding.ASCII.GetBytes("D:\\Documents\\Benign.docx").CopyTo(goodBytes, 8);
        File.WriteAllBytes(goodLnk, goodBytes);

        var plan = UnhideService.BuildPreviewCore(TestVolumes.SafeUsbFlash().ToIdentity(), _tempRoot, new SyncProgress<string>(), CancellationToken.None);

        Assert.Contains(plan.SuspiciousShortcuts, s => s.EndsWith("Report.lnk", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(plan.SuspiciousShortcuts, s => s.EndsWith("Benign.lnk", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void IsSuspiciousShortcutFile_FlagsExplorerHiddenFolderShortcut()
    {
        var lnkPath = Path.Combine(_tempRoot, "Worm.lnk");
        var bytes = new byte[64];
        bytes[0] = 0x4C;
        System.Text.Encoding.ASCII.GetBytes("explorer.exe /root, hidden").CopyTo(bytes, 8);
        File.WriteAllBytes(lnkPath, bytes);

        Assert.True(UnhideService.IsSuspiciousShortcutFile(lnkPath));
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
