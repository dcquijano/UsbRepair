using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;
using UsbRepair.Core.Validation;

namespace UsbRepair.Core.Services;

/// <summary>
/// Built-in, standalone USB threat scanner that runs directly inside the application without requiring
/// Windows Defender. Detects classic USB malware vectors: malicious <c>autorun.inf</c>, shortcut-virus
/// <c>.lnk</c> clones, double-extension disguises, hidden/system executables &amp; scripts, PE binaries
/// disguised as documents/media, worm/LOLBin script heuristics, EICAR test files, and SHA-256 hash
/// signatures (built-in plus optional technician <c>signatures.txt</c>).
/// </summary>
public sealed class UsbAntivirusScanner : IUsbAntivirusScanner
{
    private const int MaxScriptReadBytes = 128 * 1024;
    private const long MaxHashFileBytes = 50L * 1024 * 1024;
    private const int MaxQuickDepth = 1;

    private const string EicarSha256Hex = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    // Known test/reference SHA-256 signatures (includes official EICAR test file hash).
    // Uses SHA-256 only (no raw EICAR string literal) so host AV never flags UsbRepair binaries.
    private static readonly Dictionary<string, string> BuiltInSha256Signatures =
        new(StringComparer.OrdinalIgnoreCase)
        {
            [EicarSha256Hex] = "EICAR-Standard-Antivirus-Test-File",
        };

    private static readonly HashSet<string> ExecutableExtensions =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ".exe", ".dll", ".scr", ".pif", ".com", ".sys", ".ocx", ".cpl", ".msi", ".msp",
            ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".ps1", ".psm1", ".reg",
        };

    private static readonly HashSet<string> ScriptExtensions =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".ps1", ".psm1", ".reg",
        };

    private static readonly HashSet<string> DisguisableSafeExtensions =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".csv",
            ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".ico",
            ".mp3", ".wav", ".flac", ".mp4", ".avi", ".mkv", ".mov",
            ".zip", ".rar", ".7z",
        };

    private static readonly HashSet<string> DoubleExtFinalExtensions =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ".exe", ".scr", ".pif", ".com", ".bat", ".cmd", ".vbs", ".vbe",
            ".js", ".jse", ".wsf", ".wsh", ".hta", ".ps1", ".msi", ".lnk",
        };

    private static readonly (string Pattern, ThreatSeverity Severity, string Label)[] ScriptHeuristicRules =
    [
        ("scripting.filesystemobject", ThreatSeverity.Medium, "Uses FileSystemObject (common in VBScript/JScript USB worms)"),
        ("drivetype", ThreatSeverity.High, "Enumerates removable/drive types (USB worm propagation pattern)"),
        ("autorun.inf", ThreatSeverity.High, "References autorun.inf (USB autorun spreading pattern)"),
        ("createshortcut", ThreatSeverity.High, "Creates Windows shortcuts programmatically (shortcut-virus pattern)"),
        ("attrib +h +s", ThreatSeverity.High, "Hides files with Hidden+System attributes (shortcut-virus pattern)"),
        ("attrib +s +h", ThreatSeverity.High, "Hides files with System+Hidden attributes (shortcut-virus pattern)"),
        ("-encodedcommand", ThreatSeverity.Critical, "PowerShell encoded command execution (obfuscated payload)"),
        (" -enc ", ThreatSeverity.High, "PowerShell short encoded command flag (-enc)"),
        ("frombase64string", ThreatSeverity.High, "Base64 payload decoding in script"),
        ("invoke-expression", ThreatSeverity.High, "Dynamic code execution via Invoke-Expression"),
        ("downloadstring", ThreatSeverity.Critical, "Downloads and executes remote payload via DownloadString"),
        ("downloadfile", ThreatSeverity.High, "Downloads remote payload via DownloadFile"),
        ("start-bitstransfer", ThreatSeverity.High, "Downloads remote payload via BITS transfer"),
        ("certutil -urlcache", ThreatSeverity.Critical, "LOLBin remote download using certutil -urlcache"),
        ("mshta http", ThreatSeverity.Critical, "Executes remote HTA payload via mshta"),
        ("regsvr32 /s /u /i:http", ThreatSeverity.Critical, "LOLBin remote scriptlet execution via regsvr32"),
        ("currentversion\\run", ThreatSeverity.High, "Modifies Windows Run registry key for persistence"),
        ("schtasks /create", ThreatSeverity.High, "Creates scheduled task for persistence"),
    ];

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
    };

    private readonly string _quarantineRootDirectory;
    private readonly IReadOnlyList<string> _customSignaturePaths;

    public UsbAntivirusScanner(
        string? quarantineRootDirectory = null,
        IReadOnlyList<string>? customSignaturePaths = null)
    {
        _quarantineRootDirectory = string.IsNullOrWhiteSpace(quarantineRootDirectory)
            ? GetDefaultQuarantineRootDirectory()
            : quarantineRootDirectory;

        _customSignaturePaths = customSignaturePaths ?? GetDefaultSignaturePaths();
    }

    public string QuarantineRootDirectory => _quarantineRootDirectory;

    public Task<AntivirusScanReport> ScanVolumeAsync(
        UsbVolumeInfo volume,
        AntivirusScanMode mode,
        IProgress<AntivirusScanProgress>? progress,
        IProgress<string>? output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(volume);

        var volumeRoot = InputValidator.ValidateDriveRoot(volume.DriveLetter);
        return Task.Run(
            () => ScanDirectoryCore(
                volume.ToIdentity(),
                volumeRoot,
                mode,
                _customSignaturePaths,
                progress,
                output,
                ct),
            ct);
    }

    public Task<AntivirusRemediationResult> QuarantineFindingsAsync(
        UsbVolumeInfo volume,
        IReadOnlyList<AntivirusThreatFinding> findings,
        IProgress<string>? output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(volume);
        ArgumentNullException.ThrowIfNull(findings);

        var volumeRoot = InputValidator.ValidateDriveRoot(volume.DriveLetter);
        return Task.Run(
            () => QuarantineCore(
                volume.ToIdentity(),
                volumeRoot,
                findings,
                _quarantineRootDirectory,
                output,
                ct),
            ct);
    }

    public Task<AntivirusRemediationResult> DeleteFindingsAsync(
        UsbVolumeInfo volume,
        IReadOnlyList<AntivirusThreatFinding> findings,
        IProgress<string>? output,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(volume);
        ArgumentNullException.ThrowIfNull(findings);

        var volumeRoot = InputValidator.ValidateDriveRoot(volume.DriveLetter);
        return Task.Run(
            () => DeleteCore(volumeRoot, findings, output, ct),
            ct);
    }

    internal static AntivirusScanReport ScanDirectoryCore(
        DriveIdentity identity,
        string rootPath,
        AntivirusScanMode mode,
        IReadOnlyList<string>? customSignaturePaths,
        IProgress<AntivirusScanProgress>? progress,
        IProgress<string>? output,
        CancellationToken ct)
    {
        var normalizedRoot = NormalizeRoot(rootPath);
        if (!Directory.Exists(normalizedRoot))
        {
            throw new DirectoryNotFoundException($"Target root '{normalizedRoot}' does not exist or is not accessible.");
        }

        var sw = Stopwatch.StartNew();
        var (signatures, customLoaded) = LoadSignatures(customSignaturePaths);
        output?.Report($"[Antivirus] Starting {mode} built-in scan on {normalizedRoot} ({signatures.Count} SHA-256 signature(s) loaded)...");

        var findingsByPath = new Dictionary<string, MutableFinding>(StringComparer.OrdinalIgnoreCase);
        var filesScanned = 0;
        var dirsScanned = 0;
        var skipped = 0;
        long bytesScanned = 0;
        var lastReportTick = Environment.TickCount64;

        var stack = new Stack<(string DirPath, int Depth)>();
        stack.Push((normalizedRoot, 0));

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var (currentDir, depth) = stack.Pop();
            dirsScanned++;

            // Index all entry stems in this folder so shortcut-virus clones shadowing hidden items are caught.
            var hiddenStems = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string[] subDirs;
            string[] files;

            try
            {
                subDirs = Directory.GetDirectories(currentDir);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                skipped++;
                output?.Report($"[Antivirus] Skipped unreadable folder '{currentDir}': {ex.Message}");
                continue;
            }

            try
            {
                files = Directory.GetFiles(currentDir);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                skipped++;
                output?.Report($"[Antivirus] Skipped unreadable file listing in '{currentDir}': {ex.Message}");
                files = [];
            }

            foreach (var subDir in subDirs)
            {
                ct.ThrowIfCancellationRequested();
                var dirName = Path.GetFileName(subDir);

                if (depth == 0 && UnhideService.ProtectedTopLevelDirectoryNames.Contains(dirName))
                {
                    skipped++;
                    continue;
                }

                try
                {
                    var attrs = File.GetAttributes(subDir);
                    if ((attrs & FileAttributes.ReparsePoint) != 0)
                    {
                        skipped++;
                        continue;
                    }

                    var isHiddenOrSys = (attrs & (FileAttributes.Hidden | FileAttributes.System)) != 0;
                    if (isHiddenOrSys)
                    {
                        hiddenStems.Add(dirName);
                    }

                    if (mode == AntivirusScanMode.FullDeep || depth < MaxQuickDepth || isHiddenOrSys)
                    {
                        stack.Push((subDir, depth + 1));
                    }
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    skipped++;
                }
            }

            foreach (var filePath in files)
            {
                ct.ThrowIfCancellationRequested();
                var fileName = Path.GetFileName(filePath);
                var ext = Path.GetExtension(fileName);

                FileInfo info;
                FileAttributes attrs;
                try
                {
                    info = new FileInfo(filePath);
                    if (!info.Exists)
                    {
                        continue;
                    }

                    attrs = info.Attributes;
                    if ((attrs & FileAttributes.ReparsePoint) != 0)
                    {
                        skipped++;
                        continue;
                    }
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    skipped++;
                    continue;
                }

                var isHiddenOrSys = (attrs & (FileAttributes.Hidden | FileAttributes.System)) != 0;
                if (isHiddenOrSys)
                {
                    hiddenStems.Add(Path.GetFileNameWithoutExtension(fileName));
                }

                filesScanned++;
                bytesScanned += info.Length;
                var relPath = Path.GetRelativePath(normalizedRoot, filePath);

                // Report progress smoothly without flooding the UI thread.
                var now = Environment.TickCount64;
                if (progress is not null && (now - lastReportTick >= 60 || filesScanned == 1))
                {
                    lastReportTick = now;
                    var pct = mode == AntivirusScanMode.Quick
                        ? Math.Min(95.0, filesScanned * 2.0)
                        : Math.Min(95.0, Math.Log10(Math.Max(1, filesScanned)) * 28.0);
                    progress.Report(new AntivirusScanProgress(relPath, filesScanned, findingsByPath.Count, bytesScanned, pct));
                }

                InspectFile(
                    filePath,
                    relPath,
                    fileName,
                    ext,
                    info.Length,
                    attrs,
                    isHiddenOrSys,
                    depth,
                    mode,
                    hiddenStems,
                    signatures,
                    findingsByPath,
                    ct);
            }
        }

        sw.Stop();

        var orderedFindings = findingsByPath.Values
            .Select(f => f.ToImmutable())
            .OrderByDescending(f => f.Severity)
            .ThenBy(f => f.RelativePath, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var verdict = DetermineVerdict(orderedFindings);
        var summary = BuildSummary(normalizedRoot, mode, verdict, filesScanned, orderedFindings.Count, sw.Elapsed);

        progress?.Report(new AntivirusScanProgress(string.Empty, filesScanned, orderedFindings.Count, bytesScanned, 100.0));
        output?.Report($"[Antivirus] {summary}");

        return new AntivirusScanReport(
            Target: identity,
            VolumeRoot: normalizedRoot,
            Mode: mode,
            Verdict: verdict,
            FilesScanned: filesScanned,
            DirectoriesScanned: dirsScanned,
            SkippedCount: skipped,
            BytesScanned: bytesScanned,
            Duration: sw.Elapsed,
            Findings: orderedFindings,
            DefenderResult: null,
            Summary: summary,
            CustomSignaturesLoaded: customLoaded);
    }

    internal static AntivirusRemediationResult QuarantineCore(
        DriveIdentity identity,
        string rootPath,
        IReadOnlyList<AntivirusThreatFinding> findings,
        string quarantineRootDirectory,
        IProgress<string>? output,
        CancellationToken ct)
    {
        var normalizedRoot = NormalizeRoot(rootPath);
        if (findings.Count == 0)
        {
            return new AntivirusRemediationResult(0, 0, 0, null, [], "No threat items were selected for quarantine.");
        }

        var batchFolderName = $"{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..8]}";
        var batchDir = Path.Combine(quarantineRootDirectory, batchFolderName);
        Directory.CreateDirectory(batchDir);

        var manifestEntries = new List<QuarantineManifestEntry>();
        var errors = new List<string>();
        var succeeded = 0;
        var skipped = 0;
        var failed = 0;

        foreach (var finding in findings.DistinctBy(f => f.FullPath, StringComparer.OrdinalIgnoreCase))
        {
            ct.ThrowIfCancellationRequested();

            var fullPath = Path.GetFullPath(finding.FullPath);
            if (!ValidateSafeTargetFile(normalizedRoot, fullPath, out var reason))
            {
                skipped++;
                errors.Add($"Skipped '{finding.RelativePath}': {reason}");
                continue;
            }

            if (!File.Exists(fullPath))
            {
                skipped++;
                continue;
            }

            try
            {
                var safeFileName = SanitizeFileName(Path.GetFileName(fullPath));
                var quarantinedName = $"{Guid.NewGuid().ToString("N")[..8]}-{safeFileName}.quarantined";
                var destinationPath = Path.Combine(batchDir, quarantinedName);

                var sha256 = finding.Sha256Hex ?? TryComputeSha256(fullPath);

                // Clear read-only/hidden/system so the file can be removed safely after copying.
                var attrs = File.GetAttributes(fullPath);
                if ((attrs & (FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System)) != 0)
                {
                    File.SetAttributes(fullPath, FileAttributes.Normal);
                }

                // Copy + verify length + delete works reliably across different volumes (USB -> C:).
                var sourceLength = new FileInfo(fullPath).Length;
                File.Copy(fullPath, destinationPath, overwrite: false);
                var destLength = new FileInfo(destinationPath).Length;
                if (destLength != sourceLength)
                {
                    File.Delete(destinationPath);
                    throw new IOException($"Size mismatch while quarantining '{finding.RelativePath}' (expected {sourceLength}, copied {destLength}).");
                }

                File.Delete(fullPath);

                manifestEntries.Add(new QuarantineManifestEntry(
                    QuarantinedAtUtc: DateTimeOffset.UtcNow,
                    OriginalPath: fullPath,
                    QuarantineFileName: quarantinedName,
                    ThreatName: finding.ThreatName,
                    Severity: finding.Severity,
                    Category: finding.Category,
                    Reason: finding.Reason,
                    Sha256Hex: sha256,
                    DiskNumber: identity.DiskNumber,
                    DiskSerial: identity.SerialNumber));

                succeeded++;
                output?.Report($"[Antivirus] Quarantined '{finding.RelativePath}' -> '{quarantinedName}'.");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                failed++;
                var msg = $"Failed to quarantine '{finding.RelativePath}': {ex.Message}";
                errors.Add(msg);
                output?.Report($"[Antivirus] {msg}");
            }
        }

        if (manifestEntries.Count > 0)
        {
            try
            {
                var manifestPath = Path.Combine(batchDir, "manifest.json");
                var json = JsonSerializer.Serialize(manifestEntries, JsonOptions);
                File.WriteAllText(manifestPath, json, Encoding.UTF8);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                errors.Add($"Warning: failed to write quarantine manifest.json: {ex.Message}");
            }
        }
        else
        {
            TryDeleteEmptyDirectory(batchDir);
            batchDir = null;
        }

        var summary = $"Quarantine complete: {succeeded} quarantined, {skipped} skipped, {failed} failed.";
        output?.Report($"[Antivirus] {summary}");
        return new AntivirusRemediationResult(succeeded, skipped, failed, batchDir, errors, summary);
    }

    internal static AntivirusRemediationResult DeleteCore(
        string rootPath,
        IReadOnlyList<AntivirusThreatFinding> findings,
        IProgress<string>? output,
        CancellationToken ct)
    {
        var normalizedRoot = NormalizeRoot(rootPath);
        if (findings.Count == 0)
        {
            return new AntivirusRemediationResult(0, 0, 0, null, [], "No threat items were selected for deletion.");
        }

        var errors = new List<string>();
        var succeeded = 0;
        var skipped = 0;
        var failed = 0;

        foreach (var finding in findings.DistinctBy(f => f.FullPath, StringComparer.OrdinalIgnoreCase))
        {
            ct.ThrowIfCancellationRequested();

            var fullPath = Path.GetFullPath(finding.FullPath);
            if (!ValidateSafeTargetFile(normalizedRoot, fullPath, out var reason))
            {
                skipped++;
                errors.Add($"Skipped '{finding.RelativePath}': {reason}");
                continue;
            }

            if (!File.Exists(fullPath))
            {
                skipped++;
                continue;
            }

            try
            {
                var attrs = File.GetAttributes(fullPath);
                if ((attrs & (FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System)) != 0)
                {
                    File.SetAttributes(fullPath, FileAttributes.Normal);
                }

                File.Delete(fullPath);
                succeeded++;
                output?.Report($"[Antivirus] Deleted threat file '{finding.RelativePath}'.");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                failed++;
                var msg = $"Failed to delete '{finding.RelativePath}': {ex.Message}";
                errors.Add(msg);
                output?.Report($"[Antivirus] {msg}");
            }
        }

        var summary = $"Deletion complete: {succeeded} deleted, {skipped} skipped, {failed} failed.";
        output?.Report($"[Antivirus] {summary}");
        return new AntivirusRemediationResult(succeeded, skipped, failed, null, errors, summary);
    }

    public static string GetDefaultQuarantineRootDirectory()
    {
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (string.IsNullOrWhiteSpace(programData))
        {
            programData = Path.GetTempPath();
        }

        return Path.Combine(programData, "UsbRepair", "Quarantine");
    }

    public static IReadOnlyList<string> GetDefaultSignaturePaths()
    {
        var paths = new List<string>();
        var baseDir = AppContext.BaseDirectory;
        if (!string.IsNullOrWhiteSpace(baseDir))
        {
            paths.Add(Path.Combine(baseDir, "signatures.txt"));
        }

        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (!string.IsNullOrWhiteSpace(programData))
        {
            paths.Add(Path.Combine(programData, "UsbRepair", "signatures.txt"));
        }

        return paths;
    }

    private static void InspectFile(
        string filePath,
        string relPath,
        string fileName,
        string ext,
        long fileSizeBytes,
        FileAttributes attrs,
        bool isHiddenOrSys,
        int depth,
        AntivirusScanMode mode,
        HashSet<string> hiddenStems,
        Dictionary<string, string> signatures,
        Dictionary<string, MutableFinding> findingsByPath,
        CancellationToken ct)
    {
        _ = attrs;
        var isExecutable = ExecutableExtensions.Contains(ext);
        var isScript = ScriptExtensions.Contains(ext);
        var isShortcut = string.Equals(ext, ".lnk", StringComparison.OrdinalIgnoreCase);
        var isAutorun = depth == 0 && string.Equals(fileName, "autorun.inf", StringComparison.OrdinalIgnoreCase);

        // 1. Check root autorun.inf
        if (isAutorun)
        {
            InspectAutorunInf(filePath, relPath, fileSizeBytes, isHiddenOrSys, findingsByPath);
        }

        // 2. Check shortcut-virus .lnk clones
        if (isShortcut)
        {
            InspectShortcutFile(filePath, relPath, fileName, fileSizeBytes, isHiddenOrSys, hiddenStems, findingsByPath);
        }

        // 3. Check double-extension disguise (e.g., report.pdf.exe, photo.jpg.vbs)
        if (HasSuspiciousDoubleExtension(fileName))
        {
            AddFinding(
                findingsByPath,
                filePath,
                relPath,
                ThreatCategory.DoubleExtension,
                ThreatSeverity.High,
                "Suspicious.DoubleExtension",
                $"File '{fileName}' disguises an executable/script behind a document or media extension.",
                "Do NOT open this file. Quarantine it unless you intentionally created it.",
                fileSizeBytes,
                isHiddenOrSys);
        }

        // 4. Hidden or System executable/script
        if (isHiddenOrSys && isExecutable)
        {
            AddFinding(
                findingsByPath,
                filePath,
                relPath,
                ThreatCategory.HiddenExecutable,
                ThreatSeverity.High,
                "Suspicious.HiddenExecutable",
                $"Executable or script ({ext}) has Hidden/System attributes set — a common USB worm/dropper technique.",
                "Quarantine the file and scan with Windows Defender before running anything from this drive.",
                fileSizeBytes,
                isHiddenOrSys);
        }

        // 5. Inspect text header / EICAR / script heuristics / disguised PE
        byte[]? headBytes = null;
        var shouldReadHead = isScript ||
                             isAutorun ||
                             fileSizeBytes <= MaxScriptReadBytes && (mode == AntivirusScanMode.FullDeep || isExecutable) ||
                             (mode == AntivirusScanMode.FullDeep && DisguisableSafeExtensions.Contains(ext));

        if (shouldReadHead && fileSizeBytes > 0)
        {
            headBytes = TryReadHeadBytes(filePath, MaxScriptReadBytes);
        }

        if (headBytes is not null)
        {
            // 5a. EICAR standard antivirus test file detection
            if (ContainsEicarSignature(headBytes))
            {
                AddFinding(
                    findingsByPath,
                    filePath,
                    relPath,
                    ThreatCategory.EicarTestFile,
                    ThreatSeverity.Critical,
                    "Test.EICAR-Standard-Antivirus-Test-File",
                    "File contains the standard EICAR antivirus verification signature.",
                    "Safe test signature — quarantine or delete to verify antivirus remediation.",
                    fileSizeBytes,
                    isHiddenOrSys);
            }

            // 5b. Disguised Windows PE executable inside a safe extension (.jpg, .pdf, .doc, .txt, etc.)
            if (DisguisableSafeExtensions.Contains(ext) && LooksLikeWindowsPeExecutable(filePath, headBytes))
            {
                AddFinding(
                    findingsByPath,
                    filePath,
                    relPath,
                    ThreatCategory.DisguisedExecutable,
                    ThreatSeverity.Critical,
                    "Trojan.DisguisedPE",
                    $"File has safe extension '{ext}' but actually contains a Windows executable (MZ/PE) header.",
                    "Quarantine immediately and do not open this file.",
                    fileSizeBytes,
                    isHiddenOrSys);
            }

            // 5c. Script heuristics
            if (isScript || isAutorun)
            {
                InspectScriptContent(headBytes, filePath, relPath, fileSizeBytes, isHiddenOrSys, findingsByPath);
            }
        }

        // 6. SHA-256 signature lookup
        var shouldHash = fileSizeBytes > 0 &&
                         fileSizeBytes <= MaxHashFileBytes &&
                         (findingsByPath.ContainsKey(filePath) ||
                          isExecutable ||
                          isShortcut ||
                          (mode == AntivirusScanMode.FullDeep && fileSizeBytes <= 10L * 1024 * 1024));

        if (shouldHash)
        {
            ct.ThrowIfCancellationRequested();
            var hash = TryComputeSha256(filePath);
            if (!string.IsNullOrEmpty(hash))
            {
                if (signatures.TryGetValue(hash, out var threatName))
                {
                    AddFinding(
                        findingsByPath,
                        filePath,
                        relPath,
                        ThreatCategory.KnownSignature,
                        ThreatSeverity.Critical,
                        threatName,
                        $"Matched known malicious SHA-256 signature ({threatName}).",
                        "Quarantine or permanently delete immediately.",
                        fileSizeBytes,
                        isHiddenOrSys);
                }

                if (findingsByPath.TryGetValue(filePath, out var existing))
                {
                    existing.Sha256Hex = hash;
                }
            }
        }
    }

    private static void InspectAutorunInf(
        string filePath,
        string relPath,
        long fileSizeBytes,
        bool isHiddenOrSys,
        Dictionary<string, MutableFinding> findingsByPath)
    {
        var bytes = TryReadHeadBytes(filePath, MaxScriptReadBytes);
        if (bytes is null)
        {
            AddFinding(
                findingsByPath,
                filePath,
                relPath,
                ThreatCategory.Autorun,
                ThreatSeverity.Medium,
                "Suspicious.AutorunInf",
                "Found autorun.inf in the USB root directory (could not inspect contents).",
                "Quarantine unless this is a trusted vendor utility disk.",
                fileSizeBytes,
                isHiddenOrSys);
            return;
        }

        var text = DecodeBestEffortText(bytes);
        var hasOpenOrExec = false;
        var suspiciousTarget = false;

        foreach (var rawLine in text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.StartsWith(';'))
            {
                continue;
            }

            if (line.StartsWith("open=", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("shellexecute=", StringComparison.OrdinalIgnoreCase) ||
                (line.StartsWith("shell\\", StringComparison.OrdinalIgnoreCase) &&
                 line.Contains("\\command=", StringComparison.OrdinalIgnoreCase)))
            {
                hasOpenOrExec = true;
                var valuePart = line[(line.IndexOf('=') + 1)..].Trim();
                if (ExecutableExtensions.Any(ext => valuePart.Contains(ext, StringComparison.OrdinalIgnoreCase)) ||
                    valuePart.Contains("cmd", StringComparison.OrdinalIgnoreCase) ||
                    valuePart.Contains("wscript", StringComparison.OrdinalIgnoreCase) ||
                    valuePart.Contains("powershell", StringComparison.OrdinalIgnoreCase) ||
                    valuePart.Contains("rundll32", StringComparison.OrdinalIgnoreCase))
                {
                    suspiciousTarget = true;
                }
            }
        }

        if (suspiciousTarget)
        {
            AddFinding(
                findingsByPath,
                filePath,
                relPath,
                ThreatCategory.Autorun,
                ThreatSeverity.Critical,
                "Worm.AutorunInf.AutoLaunch",
                "autorun.inf contains auto-launch directives pointing to an executable or script payload.",
                "Quarantine autorun.inf immediately and inspect the referenced payload.",
                fileSizeBytes,
                isHiddenOrSys);
        }
        else if (hasOpenOrExec || isHiddenOrSys)
        {
            AddFinding(
                findingsByPath,
                filePath,
                relPath,
                ThreatCategory.Autorun,
                ThreatSeverity.High,
                "Suspicious.AutorunInf",
                hasOpenOrExec
                    ? "autorun.inf configures an auto-launch command on the USB root."
                    : "autorun.inf on the USB root is marked Hidden/System.",
                "Quarantine unless this drive intentionally uses autorun.inf.",
                fileSizeBytes,
                isHiddenOrSys);
        }
        else
        {
            AddFinding(
                findingsByPath,
                filePath,
                relPath,
                ThreatCategory.Autorun,
                ThreatSeverity.Low,
                "Notice.AutorunInf",
                "autorun.inf is present on the USB root (commonly left by icon/label configs or removed worms).",
                "Review or quarantine if you did not create it.",
                fileSizeBytes,
                isHiddenOrSys);
        }
    }

    private static void InspectShortcutFile(
        string filePath,
        string relPath,
        string fileName,
        long fileSizeBytes,
        bool isHiddenOrSys,
        HashSet<string> hiddenStems,
        Dictionary<string, MutableFinding> findingsByPath)
    {
        var stem = Path.GetFileNameWithoutExtension(fileName);
        var shadowsHiddenItem = !string.IsNullOrWhiteSpace(stem) && hiddenStems.Contains(stem);
        var suspiciousContent = UnhideService.IsSuspiciousShortcutFile(filePath);

        if (suspiciousContent && shadowsHiddenItem)
        {
            AddFinding(
                findingsByPath,
                filePath,
                relPath,
                ThreatCategory.ShortcutVirus,
                ThreatSeverity.Critical,
                "Worm.ShortcutVirus.LNK",
                $"Shortcut '{fileName}' contains suspicious launch markers AND shadows a hidden/system item with the same name.",
                "Quarantine/delete this .lnk file, then use 'Unhide Files...' to restore your real files.",
                fileSizeBytes,
                isHiddenOrSys);
        }
        else if (suspiciousContent)
        {
            AddFinding(
                findingsByPath,
                filePath,
                relPath,
                ThreatCategory.ShortcutVirus,
                ThreatSeverity.High,
                "Suspicious.Shortcut.LNK",
                $"Shortcut '{fileName}' has an invalid LNK header or invokes a script/shell host (cmd, wscript, powershell, etc.).",
                "Do NOT double-click this shortcut. Quarantine it unless you created it.",
                fileSizeBytes,
                isHiddenOrSys);
        }
        else if (shadowsHiddenItem)
        {
            AddFinding(
                findingsByPath,
                filePath,
                relPath,
                ThreatCategory.ShortcutVirus,
                ThreatSeverity.Medium,
                "Suspicious.ShadowShortcut",
                $"Shortcut '{fileName}' shares the same name as a hidden/system file or folder in this directory.",
                "Inspect before opening; if unexpected, quarantine it and restore hidden files.",
                fileSizeBytes,
                isHiddenOrSys);
        }
    }

    private static void InspectScriptContent(
        byte[] headBytes,
        string filePath,
        string relPath,
        long fileSizeBytes,
        bool isHiddenOrSys,
        Dictionary<string, MutableFinding> findingsByPath)
    {
        var text = DecodeBestEffortText(headBytes);
        var matched = new List<(ThreatSeverity Severity, string Label)>();

        foreach (var rule in ScriptHeuristicRules)
        {
            if (text.Contains(rule.Pattern, StringComparison.OrdinalIgnoreCase))
            {
                matched.Add((rule.Severity, rule.Label));
            }
        }

        if (matched.Count == 0)
        {
            return;
        }

        var maxSeverity = matched.Max(m => m.Severity);
        // Elevate when multiple suspicious behaviors appear together in a single script.
        if (matched.Count >= 3 && maxSeverity == ThreatSeverity.Medium)
        {
            maxSeverity = ThreatSeverity.High;
        }
        else if (matched.Count >= 3 && maxSeverity == ThreatSeverity.High)
        {
            maxSeverity = ThreatSeverity.Critical;
        }

        var summaryReason = string.Join("; ", matched.Take(3).Select(m => m.Label));
        if (matched.Count > 3)
        {
            summaryReason += $" (+{matched.Count - 3} more indicator(s))";
        }

        AddFinding(
            findingsByPath,
            filePath,
            relPath,
            ThreatCategory.SuspiciousScript,
            maxSeverity,
            "Heuristic.SuspiciousScript",
            summaryReason,
            "Do NOT run this script. Quarantine it unless it is a trusted script you authored.",
            fileSizeBytes,
            isHiddenOrSys);
    }

    internal static bool HasSuspiciousDoubleExtension(string fileName)
    {
        var lastExt = Path.GetExtension(fileName);
        if (string.IsNullOrEmpty(lastExt) || !DoubleExtFinalExtensions.Contains(lastExt))
        {
            return false;
        }

        var withoutLast = Path.GetFileNameWithoutExtension(fileName);
        var prevExt = Path.GetExtension(withoutLast);
        return !string.IsNullOrEmpty(prevExt) && DisguisableSafeExtensions.Contains(prevExt);
    }

    private static bool LooksLikeWindowsPeExecutable(string filePath, byte[] headBytes)
    {
        if (headBytes.Length < 64 || headBytes[0] != (byte)'M' || headBytes[1] != (byte)'Z')
        {
            return false;
        }

        var peOffset = BitConverter.ToInt32(headBytes, 0x3C);
        if (peOffset < 64 || peOffset > 16 * 1024 * 1024)
        {
            return false;
        }

        if (peOffset + 4 <= headBytes.Length)
        {
            return headBytes[peOffset] == (byte)'P' &&
                   headBytes[peOffset + 1] == (byte)'E' &&
                   headBytes[peOffset + 2] == 0 &&
                   headBytes[peOffset + 3] == 0;
        }

        // Fall back to reading the PE signature bytes directly if e_lfanew lies past the head buffer.
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length < peOffset + 4)
            {
                return false;
            }

            fs.Seek(peOffset, SeekOrigin.Begin);
            Span<byte> sig = stackalloc byte[4];
            var read = fs.Read(sig);
            return read == 4 && sig[0] == (byte)'P' && sig[1] == (byte)'E' && sig[2] == 0 && sig[3] == 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static (Dictionary<string, string> Signatures, int CustomLoaded) LoadSignatures(
        IReadOnlyList<string>? customSignaturePaths)
    {
        var map = new Dictionary<string, string>(BuiltInSha256Signatures, StringComparer.OrdinalIgnoreCase);
        var customLoaded = 0;

        if (customSignaturePaths is null)
        {
            return (map, 0);
        }

        foreach (var path in customSignaturePaths)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            {
                continue;
            }

            try
            {
                foreach (var rawLine in File.ReadLines(path))
                {
                    var line = rawLine.Trim();
                    if (line.Length == 0 || line.StartsWith('#'))
                    {
                        continue;
                    }

                    var sepIndex = line.IndexOf('|');
                    var hash = (sepIndex >= 0 ? line[..sepIndex] : line).Trim();
                    var label = sepIndex >= 0 ? line[(sepIndex + 1)..].Trim() : "Custom.SignatureMatch";
                    if (hash.Length == 64 && hash.All(Uri.IsHexDigit))
                    {
                        if (string.IsNullOrWhiteSpace(label))
                        {
                            label = "Custom.SignatureMatch";
                        }

                        if (map.TryAdd(hash, label))
                        {
                            customLoaded++;
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }

        return (map, customLoaded);
    }

    private static void AddFinding(
        Dictionary<string, MutableFinding> findingsByPath,
        string fullPath,
        string relativePath,
        ThreatCategory category,
        ThreatSeverity severity,
        string threatName,
        string reason,
        string recommendation,
        long fileSizeBytes,
        bool isHiddenOrSys)
    {
        if (findingsByPath.TryGetValue(fullPath, out var existing))
        {
            if (severity > existing.Severity)
            {
                existing.Severity = severity;
                existing.Category = category;
                existing.ThreatName = threatName;
                existing.Recommendation = recommendation;
            }

            if (!existing.Reasons.Contains(reason, StringComparer.OrdinalIgnoreCase))
            {
                existing.Reasons.Add(reason);
            }

            return;
        }

        findingsByPath[fullPath] = new MutableFinding
        {
            FullPath = fullPath,
            RelativePath = relativePath,
            Category = category,
            Severity = severity,
            ThreatName = threatName,
            Reasons = [reason],
            Recommendation = recommendation,
            FileSizeBytes = fileSizeBytes,
            IsHiddenOrSystem = isHiddenOrSys,
        };
    }

    private static AntivirusVerdict DetermineVerdict(List<AntivirusThreatFinding> findings)
    {
        if (findings.Count == 0)
        {
            return AntivirusVerdict.Clean;
        }

        return findings.Any(f => f.Severity is ThreatSeverity.Critical or ThreatSeverity.High)
            ? AntivirusVerdict.ThreatsDetected
            : AntivirusVerdict.Suspicious;
    }

    private static string BuildSummary(
        string root,
        AntivirusScanMode mode,
        AntivirusVerdict verdict,
        int filesScanned,
        int threatCount,
        TimeSpan duration)
    {
        var elapsed = duration.TotalSeconds.ToString("0.0", CultureInfo.InvariantCulture);
        return verdict switch
        {
            AntivirusVerdict.Clean =>
                $"Built-in {mode} scan on {root} completed in {elapsed}s: CLEAN ({filesScanned} file(s) scanned, 0 threats found).",
            AntivirusVerdict.Suspicious =>
                $"Built-in {mode} scan on {root} completed in {elapsed}s: SUSPICIOUS ({threatCount} item(s) flagged across {filesScanned} file(s)).",
            _ =>
                $"Built-in {mode} scan on {root} completed in {elapsed}s: THREATS DETECTED ({threatCount} item(s) flagged across {filesScanned} file(s)).",
        };
    }

    private static bool ValidateSafeTargetFile(string normalizedRoot, string fullPath, out string reason)
    {
        if (!fullPath.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase))
        {
            reason = "Path is outside the verified USB volume root.";
            return false;
        }

        if (UnhideService.IsInsideProtectedTopLevelDirectory(normalizedRoot, fullPath))
        {
            reason = "Path is inside a protected Windows metadata folder.";
            return false;
        }

        if (UnhideService.HasReparsePointAncestor(normalizedRoot, fullPath))
        {
            reason = "Path contains a reparse point / symlink ancestor.";
            return false;
        }

        try
        {
            if (File.Exists(fullPath))
            {
                var attrs = File.GetAttributes(fullPath);
                if ((attrs & FileAttributes.Directory) != 0 || (attrs & FileAttributes.ReparsePoint) != 0)
                {
                    reason = "Target is a directory or reparse point.";
                    return false;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            reason = ex.Message;
            return false;
        }

        reason = string.Empty;
        return true;
    }

    private static byte[]? TryReadHeadBytes(string filePath, int maxBytes)
    {
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var toRead = (int)Math.Min(fs.Length, maxBytes);
            if (toRead <= 0)
            {
                return null;
            }

            var buffer = new byte[toRead];
            var totalRead = 0;
            while (totalRead < toRead)
            {
                var read = fs.Read(buffer, totalRead, toRead - totalRead);
                if (read <= 0)
                {
                    break;
                }

                totalRead += read;
            }

            return totalRead == toRead ? buffer : buffer[..totalRead];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static string? TryComputeSha256(string filePath)
    {
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var hash = SHA256.HashData(fs);
            return Convert.ToHexStringLower(hash);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    internal static bool ContainsEicarSignature(ReadOnlySpan<byte> data)
    {
        // Per EICAR spec: exact 68-byte string, optionally followed by ASCII whitespace (spaces, tabs, CR, LF, SUB).
        if (data.Length < 68)
        {
            return false;
        }

        // Fast-path check for trimmed length == 68 (avoid hashing large unrelated buffers).
        var trimmed = data;
        while (trimmed.Length > 68 && trimmed[^1] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n' or 0x1A)
        {
            trimmed = trimmed[..^1];
        }

        if (trimmed.Length != 68)
        {
            return false;
        }

        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(trimmed, digest);
        return string.Equals(Convert.ToHexStringLower(digest), EicarSha256Hex, StringComparison.OrdinalIgnoreCase);
    }

    private static string DecodeBestEffortText(byte[] bytes)
    {
        // Detect UTF-16LE BOM or null-interleaved ASCII (common in obfuscated scripts/autorun).
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        {
            return Encoding.Unicode.GetString(bytes, 2, (bytes.Length - 2) & ~1);
        }

        var ascii = Encoding.Latin1.GetString(bytes);
        if (bytes.Length >= 4 && bytes[1] == 0 && bytes[3] == 0)
        {
            var utf16 = Encoding.Unicode.GetString(bytes, 0, bytes.Length & ~1);
            return ascii + "\n" + utf16;
        }

        return ascii;
    }

    private static string NormalizeRoot(string rootPath)
    {
        var normalized = Path.GetFullPath(rootPath);
        return normalized.EndsWith(Path.DirectorySeparatorChar)
            ? normalized
            : normalized + Path.DirectorySeparatorChar;
    }

    private static string SanitizeFileName(string name)
    {
        var invalid = Path.GetInvalidFileNameChars();
        var chars = name.Select(c => invalid.Contains(c) ? '_' : c).ToArray();
        var sanitized = new string(chars);
        return string.IsNullOrWhiteSpace(sanitized) ? "threat.bin" : sanitized;
    }

    private static void TryDeleteEmptyDirectory(string dir)
    {
        try
        {
            if (Directory.Exists(dir) && Directory.GetFileSystemEntries(dir).Length == 0)
            {
                Directory.Delete(dir);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private sealed class MutableFinding
    {
        public required string FullPath { get; init; }
        public required string RelativePath { get; init; }
        public required ThreatCategory Category { get; set; }
        public required ThreatSeverity Severity { get; set; }
        public required string ThreatName { get; set; }
        public required List<string> Reasons { get; init; }
        public required string Recommendation { get; set; }
        public required long FileSizeBytes { get; init; }
        public required bool IsHiddenOrSystem { get; init; }
        public string? Sha256Hex { get; set; }

        public AntivirusThreatFinding ToImmutable() =>
            new(
                FullPath,
                RelativePath,
                Category,
                Severity,
                ThreatName,
                string.Join(" | ", Reasons),
                Recommendation,
                FileSizeBytes,
                Sha256Hex,
                IsHiddenOrSystem);
    }
}
