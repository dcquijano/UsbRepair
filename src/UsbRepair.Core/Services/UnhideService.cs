using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;
using UsbRepair.Core.Validation;

namespace UsbRepair.Core.Services;

/// <summary>
/// Scoped, safe file-unhide service:
/// - Never invokes blanket <c>attrib -s -h /s</c>.
/// - Explicitly skips protected OS metadata folders (<c>System Volume Information</c>, <c>$RECYCLE.BIN</c>, etc.).
/// - Skips reparse points/symlinks to prevent symlink loops or directory traversal off the USB drive.
/// - Detects suspicious shortcut-virus <c>.lnk</c> patterns and generates a preview plan before modifying anything.
/// </summary>
public sealed class UnhideService : IUnhideService
{
    public static readonly IReadOnlySet<string> ProtectedTopLevelDirectoryNames =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "System Volume Information",
            "$RECYCLE.BIN",
            "RECYCLER",
            "Recovery",
            "Config.Msi",
            "MSOCache",
            ".Spotlight-V100",
            ".Trashes",
            ".fseventsd",
        };

    private const FileAttributes AttributesToStrip = FileAttributes.Hidden | FileAttributes.System;

    public Task<UnhidePlan> BuildPreviewAsync(
        UsbVolumeInfo volume,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(volume);
        ArgumentNullException.ThrowIfNull(output);

        var volumeRoot = InputValidator.ValidateDriveRoot(volume.DriveLetter);
        return Task.Run(() => BuildPreviewCore(volume.ToIdentity(), volumeRoot, output, ct), ct);
    }

    /// <summary>
    /// Internal testable overload that accepts any verified root directory (used by unit tests with temp folders).
    /// </summary>
    internal static UnhidePlan BuildPreviewCore(
        DriveIdentity identity,
        string rootPath,
        IProgress<string> output,
        CancellationToken ct)
    {
        var normalizedRoot = Path.GetFullPath(rootPath);
        if (!normalizedRoot.EndsWith(Path.DirectorySeparatorChar))
        {
            normalizedRoot += Path.DirectorySeparatorChar;
        }

        if (!Directory.Exists(normalizedRoot))
        {
            throw new DirectoryNotFoundException($"Target root '{normalizedRoot}' does not exist or is not accessible.");
        }

        output.Report($"[Unhide] Scanning {normalizedRoot} for hidden/system user files (skipping OS metadata folders)...");

        var itemsToUnhide = new List<UnhidePreviewItem>();
        var skippedProtected = new List<string>();
        var suspiciousShortcuts = new List<string>();

        var stack = new Stack<(string DirPath, bool IsRoot)>();
        stack.Push((normalizedRoot, true));

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var (currentDir, isRoot) = stack.Pop();

            // Index .lnk stems in the current folder so subfolder shortcut-virus clones are caught too.
            var dirLnkMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var lnkFile in Directory.EnumerateFiles(currentDir, "*.lnk", SearchOption.TopDirectoryOnly))
                {
                    ct.ThrowIfCancellationRequested();
                    var stem = Path.GetFileNameWithoutExtension(lnkFile);
                    if (!string.IsNullOrWhiteSpace(stem) && IsSuspiciousShortcutFile(lnkFile))
                    {
                        dirLnkMap[stem] = lnkFile;
                    }
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }

            IEnumerable<string> subDirs;
            try
            {
                subDirs = Directory.EnumerateDirectories(currentDir);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                output.Report($"[Unhide] Skipped unreadable folder '{currentDir}': {ex.Message}");
                continue;
            }

            foreach (var subDir in subDirs)
            {
                ct.ThrowIfCancellationRequested();
                var name = Path.GetFileName(subDir);

                if (isRoot && ProtectedTopLevelDirectoryNames.Contains(name))
                {
                    skippedProtected.Add(subDir);
                    continue;
                }

                FileAttributes attrs;
                try
                {
                    attrs = File.GetAttributes(subDir);
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    continue;
                }

                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    skippedProtected.Add($"{subDir} (reparse point / symlink)");
                    continue;
                }

                if ((attrs & AttributesToStrip) != 0)
                {
                    var hasShortcutSibling = dirLnkMap.TryGetValue(name, out var lnkPath);
                    if (hasShortcutSibling && lnkPath is not null)
                    {
                        suspiciousShortcuts.Add(lnkPath);
                    }

                    var proposed = ComputeProposedAttributes(attrs, isDirectory: true);
                    itemsToUnhide.Add(new UnhidePreviewItem(
                        FullPath: subDir,
                        RelativePath: Path.GetRelativePath(normalizedRoot, subDir),
                        IsDirectory: true,
                        CurrentAttributes: attrs,
                        ProposedAttributes: proposed,
                        HasSuspiciousShortcutSibling: hasShortcutSibling));
                }

                stack.Push((subDir, false));
            }

            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(currentDir);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                output.Report($"[Unhide] Skipped enumerating files in '{currentDir}': {ex.Message}");
                continue;
            }

            foreach (var file in files)
            {
                ct.ThrowIfCancellationRequested();

                FileAttributes attrs;
                try
                {
                    attrs = File.GetAttributes(file);
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    continue;
                }

                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    skippedProtected.Add($"{file} (reparse point / symlink)");
                    continue;
                }

                if ((attrs & AttributesToStrip) != 0)
                {
                    var stem = Path.GetFileNameWithoutExtension(file);
                    string? lnkPath = null;
                    var hasShortcutSibling = !file.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) &&
                                             dirLnkMap.TryGetValue(stem, out lnkPath);
                    if (hasShortcutSibling && lnkPath is not null)
                    {
                        suspiciousShortcuts.Add(lnkPath);
                    }

                    var proposed = ComputeProposedAttributes(attrs, isDirectory: false);
                    itemsToUnhide.Add(new UnhidePreviewItem(
                        FullPath: file,
                        RelativePath: Path.GetRelativePath(normalizedRoot, file),
                        IsDirectory: false,
                        CurrentAttributes: attrs,
                        ProposedAttributes: proposed,
                        HasSuspiciousShortcutSibling: hasShortcutSibling));
                }
            }
        }

        // Deduplicate suspicious shortcuts while preserving deterministic order.
        var uniqueShortcuts = suspiciousShortcuts
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(s => s, StringComparer.OrdinalIgnoreCase)
            .ToList();

        itemsToUnhide.Sort((a, b) => string.Compare(a.RelativePath, b.RelativePath, StringComparison.OrdinalIgnoreCase));

        output.Report(
            $"[Unhide] Preview ready: {itemsToUnhide.Count} item(s) to unhide, {skippedProtected.Count} protected path(s) skipped, {uniqueShortcuts.Count} suspicious shortcut(s) detected.");

        return new UnhidePlan(
            Target: identity,
            VolumeRoot: normalizedRoot,
            ItemsToUnhide: itemsToUnhide,
            SkippedProtectedPaths: skippedProtected,
            SuspiciousShortcuts: uniqueShortcuts);
    }

    public Task<UnhideResult> ApplyUnhideAsync(
        UnhidePlan plan,
        bool deleteFlaggedShortcuts,
        IProgress<string> output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(output);

        return Task.Run(() => ApplyUnhideCore(plan, deleteFlaggedShortcuts, output, ct), ct);
    }

    private static UnhideResult ApplyUnhideCore(
        UnhidePlan plan,
        bool deleteFlaggedShortcuts,
        IProgress<string> output,
        CancellationToken ct)
    {
        var normalizedRoot = Path.GetFullPath(plan.VolumeRoot);
        if (!normalizedRoot.EndsWith(Path.DirectorySeparatorChar))
        {
            normalizedRoot += Path.DirectorySeparatorChar;
        }

        var modified = 0;
        var skipped = 0;
        var failed = 0;
        var deletedShortcuts = 0;
        var errors = new List<string>();

        foreach (var item in plan.ItemsToUnhide)
        {
            ct.ThrowIfCancellationRequested();

            var fullPath = Path.GetFullPath(item.FullPath);
            if (!fullPath.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase))
            {
                skipped++;
                errors.Add($"Refused path outside target volume root: '{item.FullPath}'.");
                continue;
            }

            if (IsInsideProtectedTopLevelDirectory(normalizedRoot, fullPath))
            {
                skipped++;
                continue;
            }

            if (HasReparsePointAncestor(normalizedRoot, fullPath))
            {
                skipped++;
                errors.Add($"Skipped path with reparse point / symlink ancestor: '{item.RelativePath}'.");
                continue;
            }

            try
            {
                var current = File.GetAttributes(fullPath);
                if ((current & FileAttributes.ReparsePoint) != 0)
                {
                    skipped++;
                    continue;
                }

                var updated = ComputeProposedAttributes(current, (current & FileAttributes.Directory) != 0);
                if (updated == current)
                {
                    skipped++;
                    continue;
                }

                File.SetAttributes(fullPath, updated);
                modified++;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or FileNotFoundException or DirectoryNotFoundException)
            {
                failed++;
                var msg = $"Failed to update '{item.RelativePath}': {ex.Message}";
                errors.Add(msg);
                output.Report($"[Unhide] {msg}");
            }
        }

        if (deleteFlaggedShortcuts && plan.SuspiciousShortcuts.Count > 0)
        {
            foreach (var shortcutPath in plan.SuspiciousShortcuts)
            {
                ct.ThrowIfCancellationRequested();

                var fullShortcut = Path.GetFullPath(shortcutPath);
                if (!fullShortcut.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase) ||
                    !fullShortcut.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) ||
                    IsInsideProtectedTopLevelDirectory(normalizedRoot, fullShortcut) ||
                    HasReparsePointAncestor(normalizedRoot, fullShortcut))
                {
                    skipped++;
                    continue;
                }

                if (!File.Exists(fullShortcut))
                {
                    skipped++;
                    continue;
                }

                try
                {
                    var attrs = File.GetAttributes(fullShortcut);
                    if ((attrs & FileAttributes.Directory) != 0 || (attrs & FileAttributes.ReparsePoint) != 0)
                    {
                        skipped++;
                        continue;
                    }

                    // Clear read-only/hidden/system flags before removing the malicious .lnk clone.
                    if ((attrs & (FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System)) != 0)
                    {
                        File.SetAttributes(fullShortcut, FileAttributes.Normal);
                    }

                    File.Delete(fullShortcut);
                    deletedShortcuts++;
                    output.Report($"[Unhide] Deleted flagged shortcut-virus clone: {Path.GetFileName(fullShortcut)}");
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    failed++;
                    var msg = $"Failed to delete flagged shortcut '{Path.GetFileName(fullShortcut)}': {ex.Message}";
                    errors.Add(msg);
                    output.Report($"[Unhide] {msg}");
                }
            }
        }

        output.Report($"[Unhide] Completed: {modified} restored, {deletedShortcuts} flagged .lnk deleted, {skipped} skipped, {failed} failed.");
        return new UnhideResult(modified, skipped, failed, errors, deletedShortcuts);
    }

    internal static FileAttributes ComputeProposedAttributes(FileAttributes current, bool isDirectory)
    {
        var stripped = current & ~AttributesToStrip;
        if (isDirectory)
        {
            return stripped | FileAttributes.Directory;
        }

        return stripped == 0 ? FileAttributes.Normal : stripped;
    }

    internal static bool IsInsideProtectedTopLevelDirectory(string normalizedRoot, string fullPath)
    {
        var relative = Path.GetRelativePath(normalizedRoot, fullPath);
        if (string.IsNullOrEmpty(relative) || relative == ".")
        {
            return false;
        }

        var firstSegmentEnd = relative.IndexOfAny([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar]);
        var firstSegment = firstSegmentEnd < 0 ? relative : relative[..firstSegmentEnd];
        return ProtectedTopLevelDirectoryNames.Contains(firstSegment);
    }

    internal static bool HasReparsePointAncestor(string normalizedRoot, string fullPath)
    {
        try
        {
            var current = Path.GetDirectoryName(fullPath);
            while (!string.IsNullOrEmpty(current))
            {
                var normalizedCurrent = current.EndsWith(Path.DirectorySeparatorChar)
                    ? current
                    : current + Path.DirectorySeparatorChar;
                if (!normalizedCurrent.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(normalizedCurrent, normalizedRoot, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                var attrs = File.GetAttributes(current);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    return true;
                }

                var parent = Path.GetDirectoryName(current);
                if (string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                current = parent;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true;
        }

        return false;
    }

    private static readonly string[] SuspiciousShortcutMarkers =
    [
        "cmd.exe",
        "wscript.exe",
        "cscript.exe",
        "powershell",
        "pwsh",
        "rundll32",
        "mshta",
        "regsvr32",
        "explorer.exe /root",
        "explorer.exe /e",
        "explorer.exe",
        ".vbs",
        ".vbe",
        ".jse",
        ".wsf",
        ".wsh",
        ".scr",
        ".pif",
        ".bat",
        "/c start",
    ];

    internal static bool IsSuspiciousShortcutFile(string lnkPath)
    {
        try
        {
            var info = new FileInfo(lnkPath);
            if (!info.Exists || (info.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            // Cap read to 64 KiB so malformed files cannot exhaust memory.
            var toRead = (int)Math.Min(info.Length, 65536);
            if (toRead < 4)
            {
                return true;
            }

            var bytes = new byte[toRead];
            using (var fs = new FileStream(lnkPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                var read = fs.Read(bytes, 0, toRead);
                if (read < 4)
                {
                    return true;
                }

                // If it isn't a valid Windows Shell Link header (0x4C 0x00 0x00 0x00), flag it as suspicious.
                if (bytes[0] != 0x4C || bytes[1] != 0x00 || bytes[2] != 0x00 || bytes[3] != 0x00)
                {
                    return true;
                }

                var ascii = System.Text.Encoding.Latin1.GetString(bytes, 0, read);
                var utf16 = System.Text.Encoding.Unicode.GetString(bytes, 0, read & ~1);
                foreach (var marker in SuspiciousShortcutMarkers)
                {
                    if (ascii.Contains(marker, StringComparison.OrdinalIgnoreCase) ||
                        utf16.Contains(marker, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }

            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
