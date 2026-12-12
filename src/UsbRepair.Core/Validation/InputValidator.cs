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
    /// and does NOT reside on the failing source volume itself.
    /// </summary>
    public static string ValidateImageDestinationPath(string? destinationPath, char? sourceDriveLetter)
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
        var root = Path.GetPathRoot(fullPath);
        if (sourceDriveLetter is { } letter &&
            !string.IsNullOrEmpty(root) &&
            root.Length >= 2 &&
            char.ToUpperInvariant(root[0]) == char.ToUpperInvariant(letter) &&
            root[1] == ':')
        {
            throw new ArgumentException(
                $"Destination image file cannot be saved onto the source drive ({char.ToUpperInvariant(letter)}:).",
                nameof(destinationPath));
        }

        return fullPath;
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
