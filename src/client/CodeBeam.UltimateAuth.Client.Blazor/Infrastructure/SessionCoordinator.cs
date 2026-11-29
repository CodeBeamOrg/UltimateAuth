using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Diagnostics;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Client.Blazor.Infrastructure;

// TODO: Add multi-tab single refresh support.
internal sealed class SessionCoordinator : ISessionCoordinator
{
    private static readonly TimeSpan ScheduleCheckInterval = TimeSpan.FromSeconds(1);

    private readonly IUAuthClient _client;
    private readonly IUAuthTokenStore _tokenStore;
    private readonly NavigationManager _navigation;
    private readonly UAuthClientOptions _options;
    private readonly UAuthClientDiagnostics _diagnostics;
    private readonly UAuthRefreshSchedule _refreshSchedule;
    private readonly IUAuthRefreshCoordinator _refreshCoordinator;
    private readonly IClock _clock;
    private readonly ILogger<SessionCoordinator> _logger;

    private readonly object _lifecycleSync = new();
    private BackgroundRun? _run;
    private bool _disposed;
    private DateTimeOffset _refreshNotBefore;
    private long? _refreshNotBeforeEpoch;

    public event Action? ReauthRequired;

    public SessionCoordinator(
        IUAuthClient client,
        NavigationManager navigation,
        IOptions<UAuthClientOptions> options,
        UAuthClientDiagnostics diagnostics,
        UAuthRefreshSchedule refreshSchedule,
        IUAuthRefreshCoordinator refreshCoordinator,
        IClock clock,
        IUAuthTokenStore tokenStore,
        ILogger<SessionCoordinator> logger)
    {
        _client = client;
        _navigation = navigation;
        _options = options.Value;
        _diagnostics = diagnostics;
        _refreshSchedule = refreshSchedule;
        _refreshCoordinator = refreshCoordinator;
        _clock = clock;
        _tokenStore = tokenStore;
        _logger = logger;
    }

    private TimeSpan Interval => _options.AutoRefresh.Interval ?? TimeSpan.FromMinutes(5);

    public async Task StartAsync(CancellationToken ct = default)
    {
        while (true)
        {
            BackgroundRun? created = null;
            Task? previousCompletion = null;

            lock (_lifecycleSync)
            {
                ObjectDisposedException.ThrowIf(
                    _disposed,
                    this);

                if (!_options.AutoRefresh.Background)
                {
                    return;
                }

                ct.ThrowIfCancellationRequested();

                if (_run is not null)
                {
                    if (!_run.StopRequested &&
                        !_run.Source.IsCancellationRequested)
                    {
                        return;
                    }

                    previousCompletion = _run.Completion.Task;
                }
                else
                {
                    created = new BackgroundRun(ct);

                    _run = created;

                    ResetRefreshBackoff();

                    _diagnostics.MarkStarted();
                }
            }

            if (created is not null)
            {
                _ = RunAsync(created);

                return;
            }

            await previousCompletion!.WaitAsync(ct);
        }
    }

    private async Task RunAsync(BackgroundRun run)
    {
        var ct = run.Source.Token;

        try
        {
            while (!ct.IsCancellationRequested &&
                   IsCurrentRun(run))
            {
                var now = _clock.UtcNow;

                var snapshot = _tokenStore.Capture();

                var notBefore =
                    GetRefreshNotBefore(snapshot);

                var next =
                    _refreshSchedule.GetNextRefreshAt(snapshot);

                if (next is null)
                {
                    _diagnostics.SetNextAutomaticRefresh(null);

                    await Task.Delay(
                        ScheduleCheckInterval,
                        ct);

                    continue;
                }

                var scheduledAt = next.Value > notBefore
                    ? next.Value
                    : notBefore;

                _diagnostics.SetNextAutomaticRefresh(
                    scheduledAt);

                var delay = scheduledAt - now;

                if (delay > TimeSpan.Zero)
                {
                    await Task.Delay(
                        delay > ScheduleCheckInterval
                            ? ScheduleCheckInterval
                            : delay,
                        ct);

                    continue;
                }

                ct.ThrowIfCancellationRequested();

                if (!IsCurrentRun(run))
                {
                    return;
                }

                if (!_refreshSchedule.IsDue(snapshot))
                {
                    continue;
                }

                _diagnostics.SetNextAutomaticRefresh(null);

                try
                {
                    await TickCoreAsync(ct);
                }
                catch (OperationCanceledException)
                    when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(
                        ex,
                        "Background authentication refresh failed.");
                }

                if (ct.IsCancellationRequested ||
                    !IsCurrentRun(run) ||
                    _diagnostics.IsTerminated)
                {
                    return;
                }

                var current = _tokenStore.Capture();

                if (current.Epoch != snapshot.Epoch)
                {
                    continue;
                }

                if (_refreshSchedule.IsDue(current))
                {
                    DeferRefresh(
                        current,
                        _refreshSchedule.GetRetryAt(current));
                }
            }
        }
        catch (OperationCanceledException)
            when (ct.IsCancellationRequested)
        {
            // Normal coordinator shutdown.
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "Background authentication coordinator terminated unexpectedly.");
        }
        finally
        {
            await CompleteRunAsync(run);
        }
    }

    public Task StopAsync()
    {
        return StopCoreAsync(disposing: false);
    }

    public ValueTask DisposeAsync()
    {
        return new ValueTask(
            StopCoreAsync(disposing: true));
    }

    private async Task StopCoreAsync(bool disposing)
    {
        BackgroundRun? run;
        bool requestCancellation = false;

        lock (_lifecycleSync)
        {
            if (disposing)
            {
                _disposed = true;
            }

            run = _run;

            if (run is null)
            {
                return;
            }

            if (!run.StopRequested)
            {
                run.StopRequested = true;

                requestCancellation = true;

                _diagnostics.MarkStopped();
            }
        }

        if (requestCancellation)
        {
            try
            {
                run.Source.Cancel();
            }
            finally
            {
                run.CancellationCompleted.TrySetResult(true);
            }
        }

        await run.Completion.Task;
    }

    internal Task TickAsync(CancellationToken ct = default)
    {
        ThrowIfDisposed();

        return TickCoreAsync(ct);
    }

    private async Task TickCoreAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_options.AutoRefresh.Background)
        {
            return;
        }

        var expected = _tokenStore.Capture();

        var now = _clock.UtcNow;

        if (now < GetRefreshNotBefore(expected))
        {
            return;
        }

        if (!_refreshSchedule.IsDue(expected))
        {
            return;
        }

        _diagnostics.MarkAutomaticRefresh();

        var result = await _refreshCoordinator.RefreshIfCurrentAsync(UAuthRefreshTrigger.Background, expected, ct);

        if (ct.IsCancellationRequested)
        {
            return;
        }

        var current = _tokenStore.Capture();

        if (result.Outcome == RefreshOutcome.ReauthRequired)
        {
            var clearedEpoch = unchecked(
                expected.Epoch + 1);

            if (current.Epoch != clearedEpoch ||
                current.Token is not null)
            {
                return;
            }
        }
        else if (current.Epoch != expected.Epoch)
        {
            return;
        }

        if (result.Status == 429)
        {
            DeferRefresh(
                expected,
                UAuthRateLimit.NotBefore(
                    _clock.UtcNow,
                    result.RetryAfter));

            return;
        }

        if (result.Outcome != RefreshOutcome.ReauthRequired)
        {
            return;
        }

        _diagnostics.MarkTerminated(CoordinatorTerminationReason.ReauthRequired);

        switch (_options.Reauth.Behavior)
        {
            case ReauthBehavior.Redirect:
                _navigation.NavigateTo(_options.Reauth.RedirectPath ?? _options.Endpoints.Login, forceLoad: true);
                break;

            case ReauthBehavior.RaiseEvent:

                ReauthRequired?.Invoke();

                break;
        }
    }

    private bool IsCurrentRun(BackgroundRun run)
    {
        lock (_lifecycleSync)
        {
            return ReferenceEquals(_run, run) && !run.StopRequested && !_disposed;
        }
    }

    private void ThrowIfDisposed()
    {
        lock (_lifecycleSync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
        }
    }

    private void ResetRefreshBackoff()
    {
        _refreshNotBefore = default;
        _refreshNotBeforeEpoch = null;
    }

    private DateTimeOffset GetRefreshNotBefore(UAuthTokenSnapshot snapshot)
    {
        if (_refreshNotBeforeEpoch != snapshot.Epoch)
        {
            ResetRefreshBackoff();
        }

        return _refreshNotBefore;
    }

    private void DeferRefresh(UAuthTokenSnapshot expected, DateTimeOffset notBefore)
    {
        var current = _tokenStore.Capture();

        if (current.Epoch != expected.Epoch)
        {
            return;
        }

        if (_refreshNotBeforeEpoch != expected.Epoch)
        {
            _refreshNotBeforeEpoch = expected.Epoch;
            _refreshNotBefore = notBefore;

            return;
        }

        if (notBefore > _refreshNotBefore)
        {
            _refreshNotBefore = notBefore;
        }
    }

    private async Task CompleteRunAsync(BackgroundRun run)
    {
        Task? cancellationCompletion = null;

        lock (_lifecycleSync)
        {
            if (run.StopRequested)
            {
                cancellationCompletion =
                    run.CancellationCompleted.Task;
            }
            else
            {
                CompleteRunUnderLock(run);

                return;
            }
        }

        await cancellationCompletion;

        lock (_lifecycleSync)
        {
            CompleteRunUnderLock(run);
        }
    }

    private void CompleteRunUnderLock(BackgroundRun run)
    {
        try
        {
            if (ReferenceEquals(_run, run))
            {
                _diagnostics.SetNextAutomaticRefresh(null);

                _diagnostics.MarkStopped();

                _run = null;
            }

            run.Source.Dispose();
        }
        finally
        {
            run.Completion.TrySetResult(true);
        }
    }

    private sealed class BackgroundRun
    {
        public CancellationTokenSource Source { get; }

        public TaskCompletionSource<bool> Completion { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource<bool> CancellationCompleted { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public bool StopRequested { get; set; }

        public BackgroundRun(CancellationToken cancellationToken)
        {
            Source = CancellationTokenSource
                .CreateLinkedTokenSource(cancellationToken);
        }
    }
}
