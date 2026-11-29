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

    private CancellationTokenSource? _cts;
    private DateTimeOffset _refreshNotBefore;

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

    public Task StartAsync(CancellationToken ct = default)
    {
        if (!_options.AutoRefresh.Background)
            return Task.CompletedTask;

        ct.ThrowIfCancellationRequested();

        if (_cts is not null)
            return Task.CompletedTask;

        var source = CancellationTokenSource.CreateLinkedTokenSource(ct);

        _cts = source;
        _refreshNotBefore = default;

        _diagnostics.MarkStarted();

        _ = RunAsync(source);

        return Task.CompletedTask;
    }

    private async Task RunAsync(CancellationTokenSource source)
    {
        var ct = source.Token;

        try
        {
            while (!ct.IsCancellationRequested && ReferenceEquals(_cts, source))
            {
                var now = _clock.UtcNow;
                var snapshot = _tokenStore.Capture();

                var next = _refreshSchedule.GetNextRefreshAt(snapshot);

                if (next is null)
                {
                    _diagnostics.SetNextAutomaticRefresh(null);
                    await Task.Delay(ScheduleCheckInterval, ct);

                    continue;
                }

                var scheduledAt = next.Value > _refreshNotBefore
                    ? next.Value
                    : _refreshNotBefore;

                _diagnostics.SetNextAutomaticRefresh(scheduledAt);

                var delay = scheduledAt - now;

                if (delay > TimeSpan.Zero)
                {
                    await Task.Delay(delay > ScheduleCheckInterval ? ScheduleCheckInterval : delay, ct);
                    continue;
                }

                ct.ThrowIfCancellationRequested();

                if (!_refreshSchedule.IsDue(_tokenStore.Capture()))
                {
                    continue;
                }

                _diagnostics.SetNextAutomaticRefresh(null);

                try
                {
                    await TickAsync(ct);
                }
                catch (OperationCanceledException)
                    when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Background authentication refresh failed.");
                }

                if (ct.IsCancellationRequested || !ReferenceEquals(_cts, source) || _diagnostics.IsTerminated)
                {
                    return;
                }

                if (_refreshSchedule.IsDue(_tokenStore.Capture()))
                {
                    var retryAt = UAuthRateLimit.NotBefore(_clock.UtcNow, _refreshSchedule.Interval);

                    if (retryAt > _refreshNotBefore)
                        _refreshNotBefore = retryAt;
                }
            }
        }
        catch (OperationCanceledException)
            when (ct.IsCancellationRequested)
        {
            // Normal coordinator shutdown.
        }
        finally
        {
            if (ReferenceEquals(_cts, source))
            {
                _cts = null;
                _diagnostics.SetNextAutomaticRefresh(null);
            }

            source.Dispose();
        }
    }

    public Task StopAsync()
    {
        var source = _cts;

        if (source is null)
            return Task.CompletedTask;

        _cts = null;

        source.Cancel();

        _diagnostics.MarkStopped();

        return Task.CompletedTask;
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync();
    }

    internal async Task TickAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (_clock.UtcNow < _refreshNotBefore)
            return;

        var expected = _tokenStore.Capture();

        _diagnostics.MarkAutomaticRefresh();

        var result = await _refreshCoordinator.RefreshIfCurrentAsync(UAuthRefreshTrigger.Background, expected, ct);

        if (ct.IsCancellationRequested)
            return;

        var current = _tokenStore.Capture();

        if (result.Outcome == RefreshOutcome.ReauthRequired)
        {
            var clearedEpoch = unchecked(expected.Epoch + 1);

            if (current.Epoch != clearedEpoch || current.Token is not null)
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
            _refreshNotBefore = UAuthRateLimit.NotBefore(_clock.UtcNow, result.RetryAfter);
            return;
        }

        if (result.Outcome != RefreshOutcome.ReauthRequired)
            return;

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
}
