using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Client.Infrastructure;

internal sealed class UAuthRefreshCoordinator : IUAuthRefreshCoordinator
{
    private readonly IUAuthRefreshExecutor _executor;
    private readonly IUAuthTokenStore _tokenStore;
    private readonly UAuthRefreshSchedule _refreshSchedule;

    private readonly object _sync = new();

    private RefreshFlight? _inFlight;

    private sealed record RefreshFlight(
        UAuthTokenSnapshot Expected,
        UAuthRefreshTrigger Trigger,
        TaskCompletionSource<RefreshResult> Completion)
    {
        public Task<RefreshResult> Task => Completion.Task;
    }

    public UAuthRefreshCoordinator(
        IUAuthRefreshExecutor executor,
        IUAuthTokenStore tokenStore,
        UAuthRefreshSchedule refreshSchedule)
    {
        _executor = executor;
        _tokenStore = tokenStore;
        _refreshSchedule = refreshSchedule;
    }

    public Task<RefreshResult> RefreshAsync(
        UAuthRefreshTrigger trigger,
        CancellationToken ct = default)
    {
        return RunAsync(
            trigger,
            _tokenStore.Capture(),
            ct);
    }

    public Task<RefreshResult> RefreshIfCurrentAsync(
        UAuthRefreshTrigger trigger,
        UAuthTokenSnapshot expected,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(expected);

        return RunAsync(trigger, expected, ct);
    }

    private async Task<RefreshResult> RunAsync(
        UAuthRefreshTrigger trigger,
        UAuthTokenSnapshot expected,
        CancellationToken ct)
    {
        while (true)
        {
            ct.ThrowIfCancellationRequested();

            RefreshFlight flight;

            bool startExecution = false;
            bool waitAndReevaluate = false;

            lock (_sync)
            {
                var current = _tokenStore.Capture();

                if (current.Epoch != expected.Epoch)
                {
                    return Skipped("authentication_changed");
                }

                if (current.Generation != expected.Generation)
                {
                    return Skipped("token_changed");
                }

                if (_inFlight is { Task.IsCompleted: false } active)
                {
                    flight = active;

                    waitAndReevaluate =
                        active.Expected.Epoch != expected.Epoch ||
                        active.Expected.Generation != expected.Generation;
                }
                else
                {
                    if (trigger is UAuthRefreshTrigger.Proactive
                        or UAuthRefreshTrigger.Background)
                    {
                        if (!_refreshSchedule.IsDue(current))
                        {
                            return Skipped("refresh_not_due");
                        }
                    }

                    flight = new RefreshFlight(
                        current,
                        trigger,
                        new TaskCompletionSource<RefreshResult>(
                            TaskCreationOptions.RunContinuationsAsynchronously));

                    _inFlight = flight;

                    startExecution = true;
                }
            }

            if (startExecution)
            {
                _ = ExecuteFlightAsync(flight);
            }

            if (waitAndReevaluate)
            {
                try
                {
                    await flight.Task.WaitAsync(ct);
                }
                catch (Exception) when (!ct.IsCancellationRequested)
                {
                    // The completed flight belongs to another
                    // authentication lifecycle or generation.
                }

                continue;
            }

            var result = await flight.Task.WaitAsync(ct);

            ct.ThrowIfCancellationRequested();

            // Initial recovery preserves authentication state on 401.
            // Other triggers require their own failure semantics.
            if (flight.Trigger == UAuthRefreshTrigger.Recovery &&
                trigger != UAuthRefreshTrigger.Recovery &&
                result.Status == 401 &&
                result.Outcome == RefreshOutcome.ReauthRequired)
            {
                continue;
            }

            return result;
        }
    }

    private async Task ExecuteFlightAsync(
        RefreshFlight flight)
    {
        try
        {
            var result = await _executor.ExecuteAsync(
                flight.Trigger,
                flight.Expected);

            flight.Completion.TrySetResult(result);
        }
        catch (Exception ex)
        {
            flight.Completion.TrySetException(ex);
        }
        finally
        {
            lock (_sync)
            {
                if (ReferenceEquals(_inFlight, flight))
                {
                    _inFlight = null;
                }
            }
        }
    }

    private static RefreshResult Skipped(string errorCode)
    {
        return new RefreshResult
        {
            IsSuccess = false,
            Outcome = RefreshOutcome.None,
            ErrorCode = errorCode
        };
    }
}
