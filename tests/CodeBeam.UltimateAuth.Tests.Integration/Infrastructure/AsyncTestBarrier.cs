namespace CodeBeam.UltimateAuth.Tests.Integration.Infrastructure;

internal sealed class AsyncTestBarrier
{
    private readonly TaskCompletionSource<bool> _reached =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    private readonly TaskCompletionSource<bool> _released =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    public async Task ReachAsync(CancellationToken ct = default)
    {
        _reached.TrySetResult(true);
        await _released.Task.WaitAsync(ct);
    }

    public Task WaitUntilReachedAsync(CancellationToken ct = default)
    {
        return _reached.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
    }

    public void Release()
    {
        _released.TrySetResult(true);
    }
}
