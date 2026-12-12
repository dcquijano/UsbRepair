using System.Diagnostics;
using UsbRepair.Core.Services;
using UsbRepair.Tests.Fakes;

namespace UsbRepair.Tests.Unit;

public sealed class ProcessRunnerTests
{
    private readonly ProcessRunner _runner = new();

    [Fact]
    public async Task RunAsync_StreamsOutputAndPreservesArgumentsViaArgumentList()
    {
        var output = new SyncProgress<string>();
        var exitCode = await _runner.RunAsync(
            "powershell.exe",
            ["-NoProfile", "-Command", "Write-Output 'hello & safe | arg'; [Console]::Error.WriteLine('err-line'); exit 0"],
            output,
            CancellationToken.None);

        Assert.Equal(0, exitCode);
        Assert.Contains(output.Items, l => l.Contains("hello & safe | arg", StringComparison.Ordinal));
        Assert.Contains(output.Items, l => l.Contains("[stderr] err-line", StringComparison.Ordinal));
    }

    [Fact]
    public async Task RunAsync_CancellationKillsEntireProcessTree()
    {
        var output = new SyncProgress<string>();
        var childPidTcs = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);

        var progress = new Progress<string>(line =>
        {
            output.Report(line);
            if (line.StartsWith("CHILD_PID=", StringComparison.Ordinal) &&
                int.TryParse(line["CHILD_PID=".Length..].Trim(), out var pid))
            {
                childPidTcs.TrySetResult(pid);
            }
        });

        using var cts = new CancellationTokenSource();

        // Spawn a parent PowerShell process that spawns a long-lived child ping/sleep process and prints the child's PID.
        var script = "$p = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-Command','Start-Sleep -Seconds 60' -PassThru -WindowStyle Hidden; Write-Output ('CHILD_PID=' + $p.Id); Start-Sleep -Seconds 60";
        var runTask = _runner.RunAsync(
            "powershell.exe",
            ["-NoProfile", "-Command", script],
            progress,
            cts.Token);

        var childPid = await childPidTcs.Task.WaitAsync(TimeSpan.FromSeconds(15));
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => runTask);

        // Give Windows a brief moment to reap the killed process tree, then verify the child process is gone.
        var exited = false;
        for (var i = 0; i < 20; i++)
        {
            try
            {
                using var child = Process.GetProcessById(childPid);
                if (child.HasExited)
                {
                    exited = true;
                    break;
                }
            }
            catch (ArgumentException)
            {
                exited = true;
                break;
            }

            await Task.Delay(100);
        }

        Assert.True(exited, $"Expected child PID {childPid} to be terminated by Kill(entireProcessTree: true).");
    }
}
