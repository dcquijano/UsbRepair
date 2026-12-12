namespace UsbRepair.Core.Interfaces;

/// <summary>
/// Runs an external executable safely using <c>ProcessStartInfo.ArgumentList</c>,
/// streams stdout/stderr via <see cref="IProgress{T}"/>, and kills the entire process tree on cancellation.
/// </summary>
public interface IProcessRunner
{
    Task<int> RunAsync(
        string exe,
        IReadOnlyList<string> args,
        IProgress<string> output,
        CancellationToken ct);
}
