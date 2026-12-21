using System.Diagnostics;
using System.Globalization;
using System.Text;
using UsbRepair.Core.Interfaces;

namespace UsbRepair.Core.Services;

/// <summary>
/// Safe external process runner:
/// - Uses <see cref="ProcessStartInfo.ArgumentList"/> exclusively (zero shell-quoting bugs).
/// - Closes standard input immediately so interactive prompts (e.g., locale-dependent Y/N) can never hang.
/// - Uses the Windows OEM code page for console utilities (falling back to UTF-8 if unavailable).
/// - Streams stdout and stderr via <see cref="IProgress{T}"/>.
/// - Terminates the entire process tree on cancellation via <c>process.Kill(entireProcessTree: true)</c>.
/// </summary>
public sealed class ProcessRunner : IProcessRunner
{
    private static readonly Lazy<Encoding> ConsoleEncoding = new(ResolveConsoleEncoding);

    public async Task<int> RunAsync(
        string exe,
        IReadOnlyList<string> args,
        IProgress<string> output,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(exe))
        {
            throw new ArgumentException("Executable path is required.", nameof(exe));
        }

        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(output);
        ct.ThrowIfCancellationRequested();

        var encoding = ConsoleEncoding.Value;
        var startInfo = new ProcessStartInfo
        {
            FileName = exe.Trim(),
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            StandardOutputEncoding = encoding,
            StandardErrorEncoding = encoding,
        };

        foreach (var arg in args)
        {
            startInfo.ArgumentList.Add(arg ?? string.Empty);
        }

        using var process = new Process { StartInfo = startInfo };

        if (!process.Start())
        {
            throw new InvalidOperationException($"Failed to start process '{exe}'.");
        }

        // Close stdin immediately so child utilities cannot block waiting for interactive input.
        try
        {
            process.StandardInput.Close();
        }
        catch (IOException)
        {
            // Process may have already exited.
        }
        catch (ObjectDisposedException)
        {
        }

        using var cancellationRegistration = ct.Register(() => TryKillProcessTree(process));

        var stdoutTask = PumpStreamAsync(process.StandardOutput, output, isError: false, ct);
        var stderrTask = PumpStreamAsync(process.StandardError, output, isError: true, ct);

        try
        {
            await process.WaitForExitAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            TryKillProcessTree(process);
            await AwaitStreamsQuietlyAsync(stdoutTask, stderrTask).ConfigureAwait(false);
            throw;
        }

        await AwaitStreamsQuietlyAsync(stdoutTask, stderrTask).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();

        return process.ExitCode;
    }

    private static async Task PumpStreamAsync(
        StreamReader reader,
        IProgress<string> output,
        bool isError,
        CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (line is null)
                {
                    break;
                }

                if (line.Length > 0)
                {
                    output.Report(isError ? $"[stderr] {line}" : line);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Expected when the process is killed on cancellation.
        }
        catch (IOException)
        {
            // Broken pipe when process exits abruptly.
        }
    }

    private static async Task AwaitStreamsQuietlyAsync(Task stdoutTask, Task stderrTask)
    {
        try
        {
            await Task.WhenAll(stdoutTask, stderrTask).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static void TryKillProcessTree(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (InvalidOperationException)
        {
            // Already exited or disposed.
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // Process terminating or inaccessible.
        }
    }

    private static Encoding ResolveConsoleEncoding()
    {
        try
        {
            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
            var oemCodePage = CultureInfo.CurrentCulture.TextInfo.OEMCodePage;
            return Encoding.GetEncoding(oemCodePage);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            return Encoding.UTF8;
        }
    }
}
