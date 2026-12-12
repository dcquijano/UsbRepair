using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using UsbRepair.Core.Interfaces;
using UsbRepair.Core.Models;

namespace UsbRepair.Core.Services;

/// <summary>
/// Secure GitHub Releases updater for <c>dcquijano/UsbRepair</c>:
/// - Checks <c>/releases/latest</c> over HTTPS with strict host allowlisting.
/// - Downloads <c>SHA256SUMS.txt</c> alongside the target <c>.msi</c> or <c>.exe</c> and enforces
///   cryptographic SHA-256 verification before launching any update payload.
/// - Uses <c>msiexec.exe /i</c> for installed MSI upgrades (preserving Add/Remove Programs &amp; shortcuts)
///   and a safe PID-waiting swap script for portable single-file launches.
/// </summary>
public sealed partial class GitHubAppUpdater : IAppUpdater, IDisposable
{
    public const string DefaultLatestReleaseApiUrl = "https://api.github.com/repos/dcquijano/UsbRepair/releases/latest";

    private static readonly HashSet<string> AllowedDownloadHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com",
    };

    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;
    private readonly string _latestReleaseApiUrl;
    private readonly string _stagingRootDirectory;
    private readonly IAuthenticodeVerifier _authenticodeVerifier;
    private readonly bool _requireAuthenticodeSignature;

    [GeneratedRegex(@"^v?(?<major>\d+)\.(?<minor>\d+)\.(?<patch>\d+)", RegexOptions.CultureInvariant)]
    private static partial Regex SemVerRegex();

    public GitHubAppUpdater(
        HttpClient? httpClient = null,
        string? latestReleaseApiUrl = null,
        string? stagingRootDirectory = null,
        IAuthenticodeVerifier? authenticodeVerifier = null,
        bool requireAuthenticodeSignature = false)
    {
        _latestReleaseApiUrl = string.IsNullOrWhiteSpace(latestReleaseApiUrl)
            ? DefaultLatestReleaseApiUrl
            : latestReleaseApiUrl.Trim();

        _stagingRootDirectory = string.IsNullOrWhiteSpace(stagingRootDirectory)
            ? Path.Combine(Path.GetTempPath(), "UsbRepairUpdates")
            : stagingRootDirectory;

        _authenticodeVerifier = authenticodeVerifier ?? new Win32AuthenticodeVerifier();
        _requireAuthenticodeSignature = requireAuthenticodeSignature;

        if (httpClient is not null)
        {
            _httpClient = httpClient;
            _ownsHttpClient = false;
        }
        else
        {
            _httpClient = CreateDefaultHttpClient();
            _ownsHttpClient = true;
        }
    }

    public async Task<UpdateCheckResult> CheckForUpdatesAsync(Version currentVersion, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(currentVersion);
        var normalizedCurrent = NormalizeVersion(currentVersion);

        try
        {
            ValidateTrustedHttpsUrl(_latestReleaseApiUrl);

            using var request = new HttpRequestMessage(HttpMethod.Get, _latestReleaseApiUrl);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
            request.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
            request.Headers.UserAgent.ParseAdd($"UsbRepair/{normalizedCurrent}");

            using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct)
                .ConfigureAwait(false);

            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                return new UpdateCheckResult(
                    Succeeded: true,
                    IsUpdateAvailable: false,
                    CurrentVersion: normalizedCurrent,
                    Update: null,
                    Message: "No published GitHub releases were found yet.");
            }

            if (!response.IsSuccessStatusCode)
            {
                return new UpdateCheckResult(
                    Succeeded: false,
                    IsUpdateAvailable: false,
                    CurrentVersion: normalizedCurrent,
                    Update: null,
                    Message: $"Update check failed (HTTP {(int)response.StatusCode} {response.ReasonPhrase}).");
            }

            await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
            var root = doc.RootElement;

            var isDraft = root.TryGetProperty("draft", out var draftProp) && draftProp.GetBoolean();
            var isPrerelease = root.TryGetProperty("prerelease", out var preProp) && preProp.GetBoolean();
            if (isDraft || isPrerelease)
            {
                return new UpdateCheckResult(
                    Succeeded: true,
                    IsUpdateAvailable: false,
                    CurrentVersion: normalizedCurrent,
                    Update: null,
                    Message: $"You are on v{normalizedCurrent}. No stable newer release is currently available.");
            }

            var tagName = GetStringProperty(root, "tag_name");
            if (!TryParseSemanticVersion(tagName, out var latestVersion))
            {
                return new UpdateCheckResult(
                    Succeeded: false,
                    IsUpdateAvailable: false,
                    CurrentVersion: normalizedCurrent,
                    Update: null,
                    Message: $"Latest release tag '{tagName}' is not a recognized semantic version.");
            }

            var releaseTitle = GetStringProperty(root, "name");
            if (string.IsNullOrWhiteSpace(releaseTitle))
            {
                releaseTitle = $"USB Repair Tool {tagName}";
            }

            var releaseNotes = GetStringProperty(root, "body");
            var releasePageUrl = GetStringProperty(root, "html_url");
            DateTimeOffset? publishedAt = null;
            if (root.TryGetProperty("published_at", out var pubProp) &&
                pubProp.ValueKind == JsonValueKind.String &&
                DateTimeOffset.TryParse(pubProp.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsedDate))
            {
                publishedAt = parsedDate;
            }

            string? msiUrl = null;
            string? msiName = null;
            string? exeUrl = null;
            string? exeName = null;
            string? checksumsUrl = null;

            if (root.TryGetProperty("assets", out var assetsProp) && assetsProp.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in assetsProp.EnumerateArray())
                {
                    var name = GetStringProperty(asset, "name");
                    var url = GetStringProperty(asset, "browser_download_url");
                    if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(url))
                    {
                        continue;
                    }

                    if (name.EndsWith(".msi", StringComparison.OrdinalIgnoreCase) &&
                        name.Contains("win-x64", StringComparison.OrdinalIgnoreCase))
                    {
                        msiName = name;
                        msiUrl = url;
                    }
                    else if (string.Equals(name, "UsbRepair.exe", StringComparison.OrdinalIgnoreCase))
                    {
                        exeName = name;
                        exeUrl = url;
                    }
                    else if (string.Equals(name, "SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase))
                    {
                        checksumsUrl = url;
                    }
                }
            }

            var updateInfo = new AppUpdateInfo(
                LatestVersion: latestVersion,
                TagName: tagName,
                ReleaseTitle: releaseTitle,
                ReleaseNotes: releaseNotes,
                ReleasePageUrl: releasePageUrl,
                MsiDownloadUrl: msiUrl,
                MsiFileName: msiName,
                ExeDownloadUrl: exeUrl,
                ExeFileName: exeName,
                ChecksumsDownloadUrl: checksumsUrl,
                PublishedAtUtc: publishedAt);

            var isNewer = latestVersion > normalizedCurrent;
            var msg = isNewer
                ? $"Update available: v{latestVersion} (current: v{normalizedCurrent})."
                : $"USB Repair Tool is up to date (v{normalizedCurrent}).";

            return new UpdateCheckResult(
                Succeeded: true,
                IsUpdateAvailable: isNewer,
                CurrentVersion: normalizedCurrent,
                Update: updateInfo,
                Message: msg);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or InvalidOperationException)
        {
            return new UpdateCheckResult(
                Succeeded: false,
                IsUpdateAvailable: false,
                CurrentVersion: normalizedCurrent,
                Update: null,
                Message: $"Could not check for updates: {ex.Message}");
        }
    }

    public async Task<UpdateDownloadResult> DownloadAndVerifyUpdateAsync(
        AppUpdateInfo update,
        bool preferMsi,
        IProgress<string> output,
        IProgress<double>? percentProgress,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(update);
        ArgumentNullException.ThrowIfNull(output);

        UpdateInstallMode mode;
        string? downloadUrl;
        string? fileName;

        if (preferMsi && !string.IsNullOrWhiteSpace(update.MsiDownloadUrl) && !string.IsNullOrWhiteSpace(update.MsiFileName))
        {
            mode = UpdateInstallMode.MsiUpgrade;
            downloadUrl = update.MsiDownloadUrl;
            fileName = update.MsiFileName;
        }
        else if (!string.IsNullOrWhiteSpace(update.ExeDownloadUrl) && !string.IsNullOrWhiteSpace(update.ExeFileName))
        {
            mode = UpdateInstallMode.PortableExecutableReplace;
            downloadUrl = update.ExeDownloadUrl;
            fileName = update.ExeFileName;
        }
        else if (!string.IsNullOrWhiteSpace(update.MsiDownloadUrl) && !string.IsNullOrWhiteSpace(update.MsiFileName))
        {
            mode = UpdateInstallMode.MsiUpgrade;
            downloadUrl = update.MsiDownloadUrl;
            fileName = update.MsiFileName;
        }
        else
        {
            return new UpdateDownloadResult(
                Succeeded: false,
                InstallMode: UpdateInstallMode.MsiUpgrade,
                DownloadedFilePath: string.Empty,
                VerifiedSha256Hex: string.Empty,
                Update: update,
                Message: $"Release {update.TagName} does not contain a downloadable Windows x64 MSI or EXE asset.");
        }

        if (string.IsNullOrWhiteSpace(update.ChecksumsDownloadUrl))
        {
            return new UpdateDownloadResult(
                Succeeded: false,
                InstallMode: mode,
                DownloadedFilePath: string.Empty,
                VerifiedSha256Hex: string.Empty,
                Update: update,
                Message: $"Release {update.TagName} is missing SHA256SUMS.txt; refusing to install an unverified binary.");
        }

        ValidateTrustedHttpsUrl(update.ChecksumsDownloadUrl);
        ValidateTrustedHttpsUrl(downloadUrl);

        // Sanitize file name strictly so release metadata cannot traverse directories.
        var safeFileName = Path.GetFileName(fileName);
        if (string.IsNullOrWhiteSpace(safeFileName) || safeFileName != fileName)
        {
            throw new InvalidOperationException($"Refused invalid update asset file name '{fileName}'.");
        }

        output.Report($"[Updater] Fetching SHA256SUMS.txt for {update.TagName}...");
        var checksumsText = await DownloadStringAsync(update.ChecksumsDownloadUrl, ct).ConfigureAwait(false);
        var checksums = ParseSha256Sums(checksumsText);
        if (!checksums.TryGetValue(safeFileName, out var expectedHash))
        {
            return new UpdateDownloadResult(
                Succeeded: false,
                InstallMode: mode,
                DownloadedFilePath: string.Empty,
                VerifiedSha256Hex: string.Empty,
                Update: update,
                Message: $"SHA256SUMS.txt does not contain an entry for '{safeFileName}'. Refusing update.");
        }

        var versionStagingDir = Path.Combine(_stagingRootDirectory, $"v{update.LatestVersion}");
        Directory.CreateDirectory(versionStagingDir);
        var destinationPath = Path.Combine(versionStagingDir, safeFileName);

        output.Report($"[Updater] Downloading {safeFileName} from GitHub Releases...");
        try
        {
            await DownloadFileWithProgressAsync(downloadUrl, destinationPath, output, percentProgress, ct)
                .ConfigureAwait(false);

            output.Report($"[Updater] Verifying SHA-256 integrity of {safeFileName}...");
            var actualHash = await ComputeFileSha256HexAsync(destinationPath, ct).ConfigureAwait(false);

            if (!string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase))
            {
                TryDeleteFile(destinationPath);
                var mismatchMsg = $"SHA-256 verification FAILED for '{safeFileName}'! Expected {expectedHash}, got {actualHash}. Downloaded file was deleted.";
                output.Report($"[Updater] {mismatchMsg}");
                return new UpdateDownloadResult(
                    Succeeded: false,
                    InstallMode: mode,
                    DownloadedFilePath: string.Empty,
                    VerifiedSha256Hex: actualHash,
                    Update: update,
                    Message: mismatchMsg);
            }

            var authCheck = _authenticodeVerifier.VerifyFile(destinationPath);
            output.Report($"[Updater] Authenticode check: {authCheck.Summary}");

            if (authCheck.Status == AuthenticodeStatus.InvalidOrUntrusted ||
                (_requireAuthenticodeSignature && authCheck.Status != AuthenticodeStatus.ValidSignature))
            {
                TryDeleteFile(destinationPath);
                var authFailMsg = $"Authenticode verification rejected '{safeFileName}': {authCheck.Summary}. Downloaded file was deleted.";
                output.Report($"[Updater] {authFailMsg}");
                return new UpdateDownloadResult(
                    Succeeded: false,
                    InstallMode: mode,
                    DownloadedFilePath: string.Empty,
                    VerifiedSha256Hex: actualHash,
                    Update: update,
                    Message: authFailMsg);
            }

            var okMsg = $"Downloaded and verified {safeFileName} (SHA-256: {actualHash[..16]}... | {authCheck.Status}).";
            output.Report($"[Updater] {okMsg}");
            return new UpdateDownloadResult(
                Succeeded: true,
                InstallMode: mode,
                DownloadedFilePath: destinationPath,
                VerifiedSha256Hex: actualHash,
                Update: update,
                Message: okMsg);
        }
        catch (OperationCanceledException)
        {
            TryDeleteFile(destinationPath);
            throw;
        }
    }

    public UpdateLaunchPlan PrepareInstallLaunch(
        UpdateDownloadResult downloaded,
        string currentProcessPath,
        int currentProcessId)
    {
        ArgumentNullException.ThrowIfNull(downloaded);
        if (!downloaded.Succeeded || string.IsNullOrWhiteSpace(downloaded.DownloadedFilePath))
        {
            throw new InvalidOperationException("Cannot prepare update launch for an unsuccessful or unverified download.");
        }

        if (string.IsNullOrWhiteSpace(currentProcessPath))
        {
            throw new ArgumentException("Current process path is required.", nameof(currentProcessPath));
        }

        if (downloaded.InstallMode == UpdateInstallMode.MsiUpgrade)
        {
            var msiExecPath = Path.Combine(Environment.SystemDirectory, "msiexec.exe");
            var logPath = Path.Combine(Path.GetDirectoryName(downloaded.DownloadedFilePath)!, "update-msi.log");

            // Launch msiexec with basic progress UI (/qb) and full install log.
            // Because Package.wxs allows WIX_UPGRADE_DETECTED, MajorUpgrade replaces the installed version cleanly.
            return new UpdateLaunchPlan(
                InstallMode: UpdateInstallMode.MsiUpgrade,
                ExecutablePath: msiExecPath,
                Arguments: ["/i", downloaded.DownloadedFilePath, "/qb", "/l*v", logPath],
                Summary: $"Launch Windows Installer upgrade for v{downloaded.Update.LatestVersion} ({Path.GetFileName(downloaded.DownloadedFilePath)}).");
        }

        // Portable single-file self-replacement: write a clean helper script that waits for current PID to exit,
        // swaps the verified executable (with .bak rollback), and restarts the updated app.
        var scriptPath = Path.Combine(
            Path.GetDirectoryName(downloaded.DownloadedFilePath)!,
            $"apply-update-{downloaded.Update.LatestVersion}.ps1");

        var scriptContent = BuildPortableSwapScript(
            currentProcessId: currentProcessId,
            targetExePath: Path.GetFullPath(currentProcessPath),
            verifiedNewExePath: Path.GetFullPath(downloaded.DownloadedFilePath));

        File.WriteAllText(scriptPath, scriptContent, Encoding.UTF8);

        var powershellPath = Path.Combine(
            Environment.SystemDirectory,
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe");

        return new UpdateLaunchPlan(
            InstallMode: UpdateInstallMode.PortableExecutableReplace,
            ExecutablePath: powershellPath,
            Arguments: ["-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", scriptPath],
            Summary: $"Replace portable executable with verified v{downloaded.Update.LatestVersion} and restart.");
    }

    public void LaunchUpdate(UpdateLaunchPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);

        var startInfo = new ProcessStartInfo
        {
            FileName = plan.ExecutablePath,
            UseShellExecute = false,
            CreateNoWindow = plan.InstallMode == UpdateInstallMode.PortableExecutableReplace,
        };

        foreach (var arg in plan.Arguments)
        {
            startInfo.ArgumentList.Add(arg);
        }

        Process.Start(startInfo);
    }

    public static bool IsInstalledUnderProgramFiles(string? processPath)
    {
        if (string.IsNullOrWhiteSpace(processPath))
        {
            return false;
        }

        var full = Path.GetFullPath(processPath);
        var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var pfx86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

        return (!string.IsNullOrWhiteSpace(pf) && full.StartsWith(pf, StringComparison.OrdinalIgnoreCase)) ||
               (!string.IsNullOrWhiteSpace(pfx86) && full.StartsWith(pfx86, StringComparison.OrdinalIgnoreCase));
    }

    public static bool TryParseSemanticVersion(string? raw, out Version version)
    {
        version = new Version(0, 0, 0);
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var match = SemVerRegex().Match(raw.Trim());
        if (!match.Success)
        {
            return false;
        }

        var major = int.Parse(match.Groups["major"].Value, CultureInfo.InvariantCulture);
        var minor = int.Parse(match.Groups["minor"].Value, CultureInfo.InvariantCulture);
        var patch = int.Parse(match.Groups["patch"].Value, CultureInfo.InvariantCulture);
        version = new Version(major, minor, patch);
        return true;
    }

    public static Dictionary<string, string> ParseSha256Sums(string content)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(content))
        {
            return map;
        }

        foreach (var rawLine in content.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            var parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
            {
                continue;
            }

            var hash = parts[0].Trim();
            var name = parts[^1].Trim().TrimStart('*');
            if (hash.Length == 64 && hash.All(Uri.IsHexDigit) && !string.IsNullOrWhiteSpace(name))
            {
                map[Path.GetFileName(name)] = hash.ToLowerInvariant();
            }
        }

        return map;
    }

    public static void ValidateTrustedHttpsUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            throw new InvalidOperationException($"Invalid update URL '{url}'.");
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"Update URL must use HTTPS: '{url}'.");
        }

        if (!AllowedDownloadHosts.Contains(uri.Host))
        {
            throw new InvalidOperationException(
                $"Update URL host '{uri.Host}' is not in the trusted GitHub release host allowlist.");
        }
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }

    private async Task<string> DownloadStringAsync(string url, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.UserAgent.ParseAdd("UsbRepair-Updater/1.0");
        using var resp = await _httpClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();

        if (resp.RequestMessage?.RequestUri is { } finalUri)
        {
            ValidateTrustedHttpsUrl(finalUri.AbsoluteUri);
        }

        return await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
    }

    private async Task DownloadFileWithProgressAsync(
        string url,
        string destinationPath,
        IProgress<string> output,
        IProgress<double>? percentProgress,
        CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.UserAgent.ParseAdd("UsbRepair-Updater/1.0");
        using var resp = await _httpClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();

        if (resp.RequestMessage?.RequestUri is { } finalUri)
        {
            ValidateTrustedHttpsUrl(finalUri.AbsoluteUri);
        }

        var totalBytes = resp.Content.Headers.ContentLength ?? -1L;
        await using var sourceStream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using var destStream = new FileStream(
            destinationPath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 81920,
            useAsync: true);

        var buffer = new byte[81920];
        long downloaded = 0;
        var lastReportedPct = -1;

        while (true)
        {
            var read = await sourceStream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            await destStream.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
            downloaded += read;

            if (totalBytes > 0)
            {
                var pct = Math.Min(100.0, (double)downloaded * 100.0 / totalBytes);
                percentProgress?.Report(pct);

                var whole = (int)pct;
                if (whole >= lastReportedPct + 10 || whole == 100)
                {
                    lastReportedPct = whole;
                    output.Report(
                        $"[Updater] Downloaded {whole}% ({UsbVolumeInfo.FormatBytes((ulong)downloaded)} / {UsbVolumeInfo.FormatBytes((ulong)totalBytes)})");
                }
            }
        }

        await destStream.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task<string> ComputeFileSha256HexAsync(string path, CancellationToken ct)
    {
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
        var hash = await SHA256.HashDataAsync(fs, ct).ConfigureAwait(false);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static string BuildPortableSwapScript(int currentProcessId, string targetExePath, string verifiedNewExePath)
    {
        var targetEsc = targetExePath.Replace("'", "''", StringComparison.Ordinal);
        var newEsc = verifiedNewExePath.Replace("'", "''", StringComparison.Ordinal);
        var bakEsc = (targetExePath + ".bak").Replace("'", "''", StringComparison.Ordinal);

        return $$"""
            $ErrorActionPreference = 'Stop'
            $targetPid = {{currentProcessId}}
            $targetExe = '{{targetEsc}}'
            $newExe = '{{newEsc}}'
            $backupExe = '{{bakEsc}}'

            for ($i = 0; $i -lt 60; $i++) {
                if (-not (Get-Process -Id $targetPid -ErrorAction SilentlyContinue)) { break }
                Start-Sleep -Milliseconds 250
            }

            try {
                if (Test-Path $backupExe) { Remove-Item -Force $backupExe -ErrorAction SilentlyContinue }
                if (Test-Path $targetExe) { Move-Item -Force $targetExe $backupExe }
                Copy-Item -Force $newExe $targetExe
                Start-Process -FilePath $targetExe
                if (Test-Path $backupExe) { Remove-Item -Force $backupExe -ErrorAction SilentlyContinue }
            } catch {
                if ((Test-Path $backupExe) -and -not (Test-Path $targetExe)) {
                    Move-Item -Force $backupExe $targetExe -ErrorAction SilentlyContinue
                }
                throw
            }
            """;
    }

    private static Version NormalizeVersion(Version version) =>
        new(Math.Max(0, version.Major), Math.Max(0, version.Minor), Math.Max(0, version.Build));

    private static string GetStringProperty(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String
            ? prop.GetString() ?? string.Empty
            : string.Empty;

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private static HttpClient CreateDefaultHttpClient()
    {
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = true,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
        };

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromMinutes(10),
        };
    }
}
