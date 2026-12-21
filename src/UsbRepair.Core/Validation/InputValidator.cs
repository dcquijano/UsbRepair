using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using UsbRepair.Core.Models;

namespace UsbRepair.Core.Validation;

/// <summary>
/// Centralized strict input validation for every value that reaches WMI, Win32 handles,
/// or external process arguments. Free-text paths are never accepted for target volumes.
/// </summary>
public static partial class InputValidator
{
    // Matches strictly "X:" where X is A-Z.
    [GeneratedRegex(@"^[A-Z]:$", RegexOptions.CultureInvariant)]
    private static partial Regex DriveSelectorRegex();

    // Matches strictly "\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\"
    [GeneratedRegex(@"^\\\\\?\\Volume\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}\\$", RegexOptions.CultureInvariant)]
    private static partial Regex VolumeGuidRegex();

    // Characters disallowed in FAT/exFAT/NTFS volume labels.
    private static readonly char[] InvalidLabelChars = ['*', '?', '/', '\\', '|', ',', ';', ':', '+', '=', '[', ']', '<', '>', '"', '.'];

    /// <summary>
    /// Validates a drive selector against <c>^[A-Z]:$</c> and returns the normalized selector (e.g. <c>E:</c>).
    /// </summary>
    public static string ValidateDriveSelector(string? selector)
    {
        if (string.IsNullOrWhiteSpace(selector))
        {
            throw new ArgumentException("Drive selector is required.", nameof(selector));
        }

        var normalized = selector.Trim().ToUpperInvariant();
        if (!DriveSelectorRegex().IsMatch(normalized))
        {
            throw new ArgumentException(
                $"Invalid drive selector '{selector}'. Expected a single drive letter matching ^[A-Z]:$.",
                nameof(selector));
        }

        return normalized;
    }

    /// <summary>
    /// Validates a drive letter character and returns its normalized <c>X:</c> selector.
    /// </summary>
    public static string ValidateDriveLetter(char? driveLetter)
    {
        if (driveLetter is null)
        {
            throw new ArgumentException("Target volume has no assigned drive letter.", nameof(driveLetter));
        }

        return ValidateDriveSelector($"{char.ToUpperInvariant(driveLetter.Value)}:");
    }

    /// <summary>
    /// Validates a drive letter and returns its root path <c>X:\</c>.
    /// </summary>
    public static string ValidateDriveRoot(char? driveLetter) =>
        $"{ValidateDriveLetter(driveLetter)}\\";

    /// <summary>
    /// Validates a Windows Volume GUID path (<c>\\?\Volume{guid}\</c>).
    /// </summary>
    public static string ValidateVolumeGuid(string? volumeGuid)
    {
        if (string.IsNullOrWhiteSpace(volumeGuid))
        {
            throw new ArgumentException("Volume GUID is required.", nameof(volumeGuid));
        }

        var trimmed = volumeGuid.Trim();
        if (!VolumeGuidRegex().IsMatch(trimmed))
        {
            throw new ArgumentException(
                $"Invalid Volume GUID format '{volumeGuid}'.",
                nameof(volumeGuid));
        }

        return trimmed;
    }

    public static bool IsValidVolumeGuid(string? volumeGuid) =>
        !string.IsNullOrWhiteSpace(volumeGuid) && VolumeGuidRegex().IsMatch(volumeGuid.Trim());

    /// <summary>
    /// Validates and normalizes a volume label for the target file system (FAT32/exFAT max 11 chars, NTFS max 32 chars).
    /// </summary>
    public static string ValidateVolumeLabel(string? label, Models.TargetFileSystem fileSystem)
    {
        if (string.IsNullOrWhiteSpace(label))
        {
            return string.Empty;
        }

        var trimmed = label.Trim();
        var maxLength = fileSystem == Models.TargetFileSystem.Ntfs ? 32 : 11;
        if (trimmed.Length > maxLength)
        {
            throw new ArgumentException(
                $"Volume label '{trimmed}' exceeds maximum length of {maxLength} characters for {fileSystem.ToStorageName()}.",
                nameof(label));
        }

        if (fileSystem == Models.TargetFileSystem.Fat32)
        {
            try
            {
                Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
                var oemEncoding = Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage);
                var byteCount = oemEncoding.GetByteCount(trimmed);
                if (byteCount > 11)
                {
                    throw new ArgumentException(
                        $"Volume label '{trimmed}' exceeds FAT32's 11-byte OEM limit ({byteCount} bytes).",
                        nameof(label));
                }
            }
            catch (NotSupportedException)
            {
            }
        }

        foreach (var ch in trimmed)
        {
            if (char.IsControl(ch))
            {
                throw new ArgumentException("Volume label must not contain control characters.", nameof(label));
            }

            if (fileSystem != Models.TargetFileSystem.Ntfs && InvalidLabelChars.Contains(ch))
            {
                throw new ArgumentException(
                    $"Volume label contains character '{ch}' which is not allowed on {fileSystem.ToStorageName()}.",
                    nameof(label));
            }
        }

        return trimmed;
    }

    /// <summary>
    /// Validates an output path for disk imaging, ensuring it is an absolute local path
    /// and does NOT reside on the failing source volume (or any partition on the same physical disk),
    /// even via extended-length paths (<c>\\?\X:\</c>), loopback admin shares (<c>\\localhost\X$\</c>),
    /// or directory symlinks/junctions.
    /// </summary>
    public static string ValidateImageDestinationPath(
        string? destinationPath,
        char? sourceDriveLetter,
        IReadOnlyCollection<char>? blockedDriveLetters = null)
    {
        if (string.IsNullOrWhiteSpace(destinationPath))
        {
            throw new ArgumentException("Destination image file path is required.", nameof(destinationPath));
        }

        var trimmed = destinationPath.Trim();
        if (!Path.IsPathFullyQualified(trimmed))
        {
            throw new ArgumentException("Destination image path must be a fully qualified path.", nameof(destinationPath));
        }

        var fullPath = Path.GetFullPath(trimmed);

        var forbidden = new HashSet<char>();
        if (sourceDriveLetter is { } src)
        {
            forbidden.Add(char.ToUpperInvariant(src));
        }

        if (blockedDriveLetters is not null)
        {
            foreach (var ch in blockedDriveLetters)
            {
                if (ch is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z'))
                {
                    forbidden.Add(char.ToUpperInvariant(ch));
                }
            }
        }

        if (forbidden.Count > 0)
        {
            CheckPathAgainstForbiddenDrives(fullPath, forbidden);

            var resolved = TryResolveNearestExistingTarget(fullPath);
            if (!string.IsNullOrEmpty(resolved) &&
                !string.Equals(resolved, fullPath, StringComparison.OrdinalIgnoreCase))
            {
                CheckPathAgainstForbiddenDrives(resolved, forbidden);
            }
        }

        return fullPath;
    }

    private static void CheckPathAgainstForbiddenDrives(string path, HashSet<char> forbiddenDrives)
    {
        var extracted = TryExtractDriveLetterFromPath(path);
        if (extracted is { } letter && forbiddenDrives.Contains(letter))
        {
            throw new ArgumentException(
                $"Destination image file cannot be saved onto the source drive or another partition on the same physical disk ({letter}:).",
                nameof(path));
        }
    }

    internal static char? TryExtractDriveLetterFromPath(string path)
    {
        var span = path.AsSpan().Trim();
        if (span.Length < 2)
        {
            return null;
        }

        // Standard drive path: "E:\..." or "E:..."
        if (char.IsAsciiLetter(span[0]) && span[1] == ':')
        {
            return char.ToUpperInvariant(span[0]);
        }

        // Extended-length or device prefix: "\\?\E:\...", "\\.\E:\..."
        if ((span.StartsWith(@"\\?\", StringComparison.Ordinal) || span.StartsWith(@"\\.\", StringComparison.Ordinal)) &&
            span.Length >= 6 &&
            char.IsAsciiLetter(span[4]) &&
            span[5] == ':')
        {
            return char.ToUpperInvariant(span[4]);
        }

        // Extended UNC prefix: "\\?\UNC\localhost\E$\..."
        var uncBody = span.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)
            ? span[8..]
            : span.StartsWith(@"\\", StringComparison.Ordinal)
                ? span[2..]
                : ReadOnlySpan<char>.Empty;

        if (!uncBody.IsEmpty)
        {
            var sep = uncBody.IndexOfAny('\\', '/');
            if (sep > 0)
            {
                var host = uncBody[..sep];
                var rest = uncBody[(sep + 1)..];
                if (IsLoopbackHost(host) && rest.Length >= 2 && char.IsAsciiLetter(rest[0]) && rest[1] == '$' &&
                    (rest.Length == 2 || rest[2] is '\\' or '/'))
                {
                    return char.ToUpperInvariant(rest[0]);
                }
            }
        }

        return null;
    }

    private static bool IsLoopbackHost(ReadOnlySpan<char> host) =>
        host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
        host.Equals("127.0.0.1", StringComparison.Ordinal) ||
        host.Equals("::1", StringComparison.Ordinal) ||
        host.Equals(".", StringComparison.Ordinal) ||
        host.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase);

    private static string? TryResolveNearestExistingTarget(string fullPath)
    {
        try
        {
            var current = fullPath;
            var changedAny = false;

            for (var hop = 0; hop < 8; hop++)
            {
                var next = ResolveSingleLinkHop(current);
                if (next is null || string.Equals(next, current, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                current = next;
                changedAny = true;
            }

            return changedAny ? current : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    private static string? ResolveSingleLinkHop(string fullPath)
    {
        var current = fullPath;
        var suffix = new Stack<string>();

        while (!string.IsNullOrEmpty(current) && !File.Exists(current) && !Directory.Exists(current))
        {
            var parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            suffix.Push(Path.GetFileName(current));
            current = parent;
        }

        if (string.IsNullOrEmpty(current))
        {
            return null;
        }

        FileSystemInfo info = Directory.Exists(current)
            ? new DirectoryInfo(current)
            : new FileInfo(current);

        var target = info.ResolveLinkTarget(returnFinalTarget: true);
        if (target is null)
        {
            var ancestor = Path.GetDirectoryName(current);
            while (!string.IsNullOrEmpty(ancestor))
            {
                var dirInfo = new DirectoryInfo(ancestor);
                var dirTarget = dirInfo.ResolveLinkTarget(returnFinalTarget: true);
                if (dirTarget is not null)
                {
                    var relative = Path.GetRelativePath(ancestor, current);
                    var rebuilt = Path.Combine(dirTarget.FullName, relative);
                    while (suffix.Count > 0)
                    {
                        rebuilt = Path.Combine(rebuilt, suffix.Pop());
                    }

                    return Path.GetFullPath(rebuilt);
                }

                var next = Path.GetDirectoryName(ancestor);
                if (string.Equals(next, ancestor, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                ancestor = next;
            }

            return null;
        }

        var resolved = target.FullName;
        while (suffix.Count > 0)
        {
            resolved = Path.Combine(resolved, suffix.Pop());
        }

        return Path.GetFullPath(resolved);
    }

    /// <summary>
    /// Escapes a string literal safely for a WQL single-quoted query value.
    /// </summary>
    public static string EscapeWqlString(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return value.Replace("\\", "\\\\", StringComparison.Ordinal)
                    .Replace("'", "\\'", StringComparison.Ordinal);
    }
}
