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

    private sealed record RefreshFlight(UAuthTokenSnapshot Expected, TaskCompletionSource<RefreshResult> Completion)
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

    public Task<RefreshResult> RefreshAsync(UAuthRefreshTrigger trigger, CancellationToken ct = default)
    {
        return RunAsync(trigger, _tokenStore.Capture(), ct);
    }

    public Task<RefreshResult> RefreshIfCurrentAsync(UAuthRefreshTrigger trigger, UAuthTokenSnapshot expected, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(expected);

        return RunAsync(trigger, expected, ct);
    }

    private async Task<RefreshResult> RunAsync(UAuthRefreshTrigger trigger, UAuthTokenSnapshot expected, CancellationToken ct)
    {
        while (true)
        {
            ct.ThrowIfCancellationRequested();

            RefreshFlight flight;
            bool startExecution = false;
            bool waitForPreviousEpoch = false;

            lock (_sync)
            {
                var current = _tokenStore.Capture();

                if (current.Epoch != expected.Epoch)
                {
                    return Skipped("authentication_changed");
                }

                if (_inFlight is { Task.IsCompleted: false } active)
                {
                    flight = active;

                    waitForPreviousEpoch = active.Expected.Epoch != expected.Epoch;
                }
                else
                {
                    if (current.Generation != expected.Generation)
                    {
                        return Skipped("token_changed");
                    }

                    if (trigger is UAuthRefreshTrigger.Proactive or UAuthRefreshTrigger.Background)
                    {
                        if (!_refreshSchedule.IsDue(current))
                        {
                            return Skipped("refresh_not_due");
                        }
                    }

                    flight = new RefreshFlight(current, new TaskCompletionSource<RefreshResult>(TaskCreationOptions.RunContinuationsAsynchronously));

                    _inFlight = flight;
                    startExecution = true;
                }
            }

            if (startExecution)
            {
                _ = ExecuteFlightAsync(trigger, flight);
            }

            if (!waitForPreviousEpoch)
            {
                return await flight.Task.WaitAsync(ct);
            }

            // Do not start a second browser refresh while a refresh from a previous authentication epoch is still running.
            try
            {
                await flight.Task.WaitAsync(ct);
            }
            catch (Exception) when (!ct.IsCancellationRequested)
            {
                // The previous flight belongs to another authentication lifecycle.
            }

            // Re-evaluate the original snapshot and schedule.
        }
    }

    private async Task ExecuteFlightAsync(UAuthRefreshTrigger trigger, RefreshFlight flight)
    {
        try
        {
            var result = await _executor.ExecuteAsync(trigger, flight.Expected);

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
