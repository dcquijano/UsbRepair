using System.Net;
using System.Security.Cryptography;
using System.Text;
using UsbRepair.Core.Models;
using UsbRepair.Core.Services;
using UsbRepair.Tests.Fakes;

namespace UsbRepair.Tests.Unit;

public sealed class GitHubAppUpdaterTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"UsbRepair_UpdateTest_{Guid.NewGuid():N}");

    public GitHubAppUpdaterTests()
    {
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public async Task CheckForUpdatesAsync_DetectsNewerVersionAndExtractsAssets()
    {
        const string json = """
            {
              "tag_name": "v1.2.0",
              "name": "USB Repair Tool v1.2.0 — Faster Imaging",
              "body": "### Highlights\n- Improved imaging speed",
              "html_url": "https://github.com/dcquijano/UsbRepair/releases/tag/v1.2.0",
              "draft": false,
              "prerelease": false,
              "published_at": "2026-12-15T10:00:00Z",
              "assets": [
                {
                  "name": "UsbRepair-1.2.0-win-x64.msi",
                  "browser_download_url": "https://github.com/dcquijano/UsbRepair/releases/download/v1.2.0/UsbRepair-1.2.0-win-x64.msi"
                },
                {
                  "name": "UsbRepair.exe",
                  "browser_download_url": "https://github.com/dcquijano/UsbRepair/releases/download/v1.2.0/UsbRepair.exe"
                },
                {
                  "name": "SHA256SUMS.txt",
                  "browser_download_url": "https://github.com/dcquijano/UsbRepair/releases/download/v1.2.0/SHA256SUMS.txt"
                }
              ]
            }
            """;

        using var http = new HttpClient(new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        }));
        using var updater = new GitHubAppUpdater(http, stagingRootDirectory: _tempDir);

        var newer = await updater.CheckForUpdatesAsync(new Version(1, 1, 0));
        Assert.True(newer.Succeeded);
        Assert.True(newer.IsUpdateAvailable);
        Assert.NotNull(newer.Update);
        Assert.Equal(new Version(1, 2, 0), newer.Update.LatestVersion);
        Assert.Equal("UsbRepair-1.2.0-win-x64.msi", newer.Update.MsiFileName);
        Assert.Equal("UsbRepair.exe", newer.Update.ExeFileName);
        Assert.NotNull(newer.Update.ChecksumsDownloadUrl);

        var same = await updater.CheckForUpdatesAsync(new Version(1, 2, 0));
        Assert.True(same.Succeeded);
        Assert.False(same.IsUpdateAvailable);
    }

    [Fact]
    public async Task DownloadAndVerifyUpdateAsync_SucceedsWhenSha256MatchesAndRejectsTamperedPayload()
    {
        var payloadBytes = Encoding.UTF8.GetBytes("verified-msi-binary-content-v1.2.0");
        var validHash = Convert.ToHexString(SHA256.HashData(payloadBytes)).ToLowerInvariant();
        var validSums = $"{validHash}  UsbRepair-1.2.0-win-x64.msi\n";
        var wrongSums = $"{new string('0', 64)}  UsbRepair-1.2.0-win-x64.msi\n";

        var update = new AppUpdateInfo(
            LatestVersion: new Version(1, 2, 0),
            TagName: "v1.2.0",
            ReleaseTitle: "USB Repair Tool v1.2.0",
            ReleaseNotes: "Notes",
            ReleasePageUrl: "https://github.com/dcquijano/UsbRepair/releases/tag/v1.2.0",
            MsiDownloadUrl: "https://github.com/dcquijano/UsbRepair/releases/download/v1.2.0/UsbRepair-1.2.0-win-x64.msi",
            MsiFileName: "UsbRepair-1.2.0-win-x64.msi",
            ExeDownloadUrl: "https://github.com/dcquijano/UsbRepair/releases/download/v1.2.0/UsbRepair.exe",
            ExeFileName: "UsbRepair.exe",
            ChecksumsDownloadUrl: "https://github.com/dcquijano/UsbRepair/releases/download/v1.2.0/SHA256SUMS.txt",
            PublishedAtUtc: DateTimeOffset.UtcNow);

        // 1. Valid SHA-256 succeeds
        using (var okHttp = new HttpClient(new StubHttpHandler(req =>
        {
            if (req.RequestUri!.AbsoluteUri.EndsWith("SHA256SUMS.txt", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(validSums) };
            }

            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(payloadBytes) };
        })))
        using (var updater = new GitHubAppUpdater(okHttp, stagingRootDirectory: _tempDir))
        {
            var res = await updater.DownloadAndVerifyUpdateAsync(
                update,
                preferMsi: true,
                new SyncProgress<string>(),
                new SyncProgress<double>());

            Assert.True(res.Succeeded, res.Message);
            Assert.Equal(UpdateInstallMode.MsiUpgrade, res.InstallMode);
            Assert.Equal(validHash, res.VerifiedSha256Hex);
            Assert.True(File.Exists(res.DownloadedFilePath));

            var launch = updater.PrepareInstallLaunch(res, @"C:\Program Files\UsbRepair\UsbRepair.exe", currentProcessId: 1234);
            Assert.Equal(UpdateInstallMode.MsiUpgrade, launch.InstallMode);
            Assert.EndsWith("msiexec.exe", launch.ExecutablePath, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("/i", launch.Arguments);
            Assert.Contains(res.DownloadedFilePath, launch.Arguments);
        }

        // 2. Tampered SHA-256 is rejected and the file is deleted
        using (var badHttp = new HttpClient(new StubHttpHandler(req =>
        {
            if (req.RequestUri!.AbsoluteUri.EndsWith("SHA256SUMS.txt", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(wrongSums) };
            }

            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(payloadBytes) };
        })))
        using (var updater = new GitHubAppUpdater(badHttp, stagingRootDirectory: _tempDir))
        {
            var res = await updater.DownloadAndVerifyUpdateAsync(
                update,
                preferMsi: true,
                new SyncProgress<string>(),
                new SyncProgress<double>());

            Assert.False(res.Succeeded);
            Assert.Contains("SHA-256 verification FAILED", res.Message, StringComparison.Ordinal);
            Assert.False(File.Exists(Path.Combine(_tempDir, "v1.2.0", "UsbRepair-1.2.0-win-x64.msi")));
        }
    }

    [Fact]
    public void ValidateTrustedHttpsUrl_BlocksHttpAndUntrustedHosts()
    {
        GitHubAppUpdater.ValidateTrustedHttpsUrl("https://github.com/dcquijano/UsbRepair/releases/download/v1.0.0/UsbRepair.exe");
        GitHubAppUpdater.ValidateTrustedHttpsUrl("https://objects.githubusercontent.com/some/asset");

        Assert.Throws<InvalidOperationException>(() =>
            GitHubAppUpdater.ValidateTrustedHttpsUrl("http://github.com/dcquijano/UsbRepair/releases/download/v1.0.0/UsbRepair.exe"));
        Assert.Throws<InvalidOperationException>(() =>
            GitHubAppUpdater.ValidateTrustedHttpsUrl("https://evil.example.com/UsbRepair.exe"));
    }

    [Fact]
    public void PrepareInstallLaunch_GeneratesPortableSwapScriptForPortableMode()
    {
        var stagedExe = Path.Combine(_tempDir, "v1.2.0", "UsbRepair.exe");
        Directory.CreateDirectory(Path.GetDirectoryName(stagedExe)!);
        var stagedBytes = Encoding.UTF8.GetBytes("new-exe");
        File.WriteAllBytes(stagedExe, stagedBytes);
        var stagedHash = Convert.ToHexString(SHA256.HashData(stagedBytes)).ToLowerInvariant();

        var update = new AppUpdateInfo(
            new Version(1, 2, 0),
            "v1.2.0",
            "v1.2.0",
            string.Empty,
            string.Empty,
            null,
            null,
            "https://github.com/dcquijano/UsbRepair/releases/download/v1.2.0/UsbRepair.exe",
            "UsbRepair.exe",
            "https://github.com/dcquijano/UsbRepair/releases/download/v1.2.0/SHA256SUMS.txt",
            null);

        var downloaded = new UpdateDownloadResult(
            true,
            UpdateInstallMode.PortableExecutableReplace,
            stagedExe,
            stagedHash,
            update,
            "ok");

        using var updater = new GitHubAppUpdater(stagingRootDirectory: _tempDir);
        var plan = updater.PrepareInstallLaunch(downloaded, @"D:\Tools\UsbRepair.exe", currentProcessId: 9999);

        Assert.Equal(UpdateInstallMode.PortableExecutableReplace, plan.InstallMode);
        Assert.EndsWith("powershell.exe", plan.ExecutablePath, StringComparison.OrdinalIgnoreCase);
        var scriptPath = plan.Arguments[^1];
        Assert.True(File.Exists(scriptPath));
        var scriptText = File.ReadAllText(scriptPath);
        Assert.Contains("$targetPid = 9999", scriptText, StringComparison.Ordinal);
        Assert.Contains("$started = $false", scriptText, StringComparison.Ordinal);
        Assert.Contains(@"D:\Tools\UsbRepair.exe", scriptText, StringComparison.Ordinal);
    }

    [Fact]
    public void IsInstalledUnderProgramFiles_DoesNotMatchPrefixSiblingDirectory()
    {
        var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        Assert.True(GitHubAppUpdater.IsInstalledUnderProgramFiles(Path.Combine(pf, "UsbRepair", "UsbRepair.exe")));
        Assert.False(GitHubAppUpdater.IsInstalledUnderProgramFiles(pf + "2\\UsbRepair.exe"));
    }

    [Fact]
    public async Task CheckForUpdatesAsync_BlocksRedirectToUntrustedHostBeforeConnecting()
    {
        var requestedHosts = new List<string>();
        using var http = new HttpClient(new StubHttpHandler(req =>
        {
            requestedHosts.Add(req.RequestUri!.Host);
            var redirect = new HttpResponseMessage(HttpStatusCode.Found);
            redirect.Headers.Location = new Uri("https://evil.example.com/latest.json");
            return redirect;
        }));
        using var updater = new GitHubAppUpdater(http, stagingRootDirectory: _tempDir);

        var res = await updater.CheckForUpdatesAsync(new Version(1, 0, 0));
        Assert.False(res.Succeeded);
        Assert.DoesNotContain("evil.example.com", requestedHosts);
    }

    [Fact]
    public async Task DownloadAndVerifyUpdateAsync_RejectsUnpinnedSignerThumbprint()
    {
        var payloadBytes = Encoding.UTF8.GetBytes("signed-by-other-cert");
        var validHash = Convert.ToHexString(SHA256.HashData(payloadBytes)).ToLowerInvariant();
        var sums = $"{validHash}  UsbRepair-1.2.0-win-x64.msi\n";

        var update = new AppUpdateInfo(
            new Version(1, 2, 0),
            "v1.2.0",
            "v1.2.0",
            string.Empty,
            string.Empty,
            "https://github.com/dcquijano/UsbRepair/releases/download/v1.2.0/UsbRepair-1.2.0-win-x64.msi",
            "UsbRepair-1.2.0-win-x64.msi",
            null,
            null,
            "https://github.com/dcquijano/UsbRepair/releases/download/v1.2.0/SHA256SUMS.txt",
            null);

        using var http = new HttpClient(new StubHttpHandler(req =>
            req.RequestUri!.AbsoluteUri.EndsWith("SHA256SUMS.txt", StringComparison.Ordinal)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(sums) }
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(payloadBytes) }));

        var otherSigner = new FakeAuthenticodeVerifier
        {
            ResultToReturn = new AuthenticodeCheckResult(AuthenticodeStatus.ValidSignature, "Valid", "CN=Other", "DEADBEEF"),
        };

        using var updater = new GitHubAppUpdater(
            http,
            stagingRootDirectory: _tempDir,
            authenticodeVerifier: otherSigner,
            requireAuthenticodeSignature: true,
            pinnedSignerThumbprints: ["AABBCCDD"]);

        var res = await updater.DownloadAndVerifyUpdateAsync(update, preferMsi: true, new SyncProgress<string>(), null);
        Assert.False(res.Succeeded);
        Assert.Contains("pinned publisher certificate", res.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task DownloadAndVerifyUpdateAsync_RejectsInvalidAuthenticodeSignature()
    {
        var payloadBytes = Encoding.UTF8.GetBytes("tampered-signature-payload");
        var validHash = Convert.ToHexString(SHA256.HashData(payloadBytes)).ToLowerInvariant();
        var sums = $"{validHash}  UsbRepair-1.2.0-win-x64.msi\n";

        var update = new AppUpdateInfo(
            new Version(1, 2, 0),
            "v1.2.0",
            "v1.2.0",
            string.Empty,
            string.Empty,
            "https://github.com/dcquijano/UsbRepair/releases/download/v1.2.0/UsbRepair-1.2.0-win-x64.msi",
            "UsbRepair-1.2.0-win-x64.msi",
            null,
            null,
            "https://github.com/dcquijano/UsbRepair/releases/download/v1.2.0/SHA256SUMS.txt",
            null);

        using var http = new HttpClient(new StubHttpHandler(req =>
            req.RequestUri!.AbsoluteUri.EndsWith("SHA256SUMS.txt", StringComparison.Ordinal)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(sums) }
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(payloadBytes) }));

        var badSigVerifier = new FakeAuthenticodeVerifier
        {
            ResultToReturn = new AuthenticodeCheckResult(AuthenticodeStatus.InvalidOrUntrusted, "Signature tampered."),
        };

        using var updater = new GitHubAppUpdater(http, stagingRootDirectory: _tempDir, authenticodeVerifier: badSigVerifier);
        var res = await updater.DownloadAndVerifyUpdateAsync(update, preferMsi: true, new SyncProgress<string>(), null);

        Assert.False(res.Succeeded);
        Assert.Contains("Authenticode verification rejected", res.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(_tempDir, "v1.2.0", "UsbRepair-1.2.0-win-x64.msi")));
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

    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = responder(request);
            response.RequestMessage = request;
            return Task.FromResult(response);
        }
    }
}
