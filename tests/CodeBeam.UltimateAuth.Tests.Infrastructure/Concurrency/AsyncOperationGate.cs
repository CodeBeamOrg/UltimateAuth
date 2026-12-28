namespace CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;

/// <summary>Pauses an operation at a named boundary until the test releases it.</summary>
public sealed class AsyncOperationGate(string boundary, TimeSpan timeout)
{
    private readonly TaskCompletionSource _reached = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _released = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public Task ReachAsync(CancellationToken ct)
    {
        _reached.TrySetResult();
        return WaitAsync(_released.Task, "release", ct);
    }

    public Task WaitUntilReachedAsync(CancellationToken ct) => WaitAsync(_reached.Task, "arrival", ct);

    // Release is permanent and idempotent, including release before arrival.
    public void Release() => _released.TrySetResult();

    private async Task WaitAsync(Task signal, string expected, CancellationToken ct)
    {
        try
        {
            await signal.WaitAsync(timeout, ct);
        }
        catch (TimeoutException ex)
        {
            throw new TimeoutException($"Timed out after {timeout} awaiting {expected} at '{boundary}'.", ex);
        }
    }
}
