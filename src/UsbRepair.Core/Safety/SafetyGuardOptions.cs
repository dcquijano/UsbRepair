namespace UsbRepair.Core.Safety;

/// <summary>
/// Configuration for <see cref="SafetyGuard"/>.
/// Production defaults strictly permit only USB bus disks and reject all virtual/internal disks.
/// </summary>
public sealed class SafetyGuardOptions
{
    /// <summary>
    /// Explicit allowlist of file-backed virtual disk <c>UniqueId</c> values permitted ONLY for
    /// automated VHDX integration tests. Must remain empty in production.
    /// </summary>
    public IReadOnlySet<string> AllowedTestVirtualDiskUniqueIds { get; init; } =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// System drive selector (e.g., <c>C:</c>) used as defense-in-depth alongside WMI IsBoot/IsSystem flags.
    /// </summary>
    public string SystemDriveSelector { get; init; } = ResolveDefaultSystemDrive();

    private static string ResolveDefaultSystemDrive()
    {
        var sysDir = Environment.SystemDirectory;
        if (!string.IsNullOrWhiteSpace(sysDir) && sysDir.Length >= 2 && sysDir[1] == ':')
        {
            return $"{char.ToUpperInvariant(sysDir[0])}:";
        }

        var env = Environment.GetEnvironmentVariable("SystemDrive");
        if (!string.IsNullOrWhiteSpace(env) && env.Length >= 2 && env[1] == ':')
        {
            return $"{char.ToUpperInvariant(env[0])}:";
        }

        return "C:";
    }
}
