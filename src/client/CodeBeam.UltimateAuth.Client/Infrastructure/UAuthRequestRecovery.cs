using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Client.Infrastructure;

internal sealed class UAuthRequestRecovery : IUAuthRequestRecovery
{
    private readonly IUAuthTokenStore _tokenStore;
    private readonly IUAuthRefreshCoordinator _coordinator;
    private readonly UAuthRefreshSchedule _refreshSchedule;
    private readonly UAuthClientAutoRefreshOptions _options;
    private readonly IClock _clock;

    public UAuthRequestRecovery(
        IUAuthTokenStore tokenStore,
        IUAuthRefreshCoordinator coordinator,
        UAuthRefreshSchedule refreshSchedule,
        IOptions<UAuthClientOptions> options,
        IClock clock)
    {
        _tokenStore = tokenStore;
        _coordinator = coordinator;
        _refreshSchedule = refreshSchedule;
        _options = options.Value.AutoRefresh;
        _clock = clock;
    }

    public async Task<UAuthRequestPreparationResult> PrepareAsync(CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var snapshot = _tokenStore.Capture();

        if (!_options.Proactive || !_refreshSchedule.IsDue(snapshot))
        {
            return new(snapshot);
        }

        var result = await _coordinator.RefreshIfCurrentAsync(UAuthRefreshTrigger.Proactive, snapshot, ct);

        ct.ThrowIfCancellationRequested();

        var current = _tokenStore.Capture();

        if (result.Outcome == RefreshOutcome.ReauthRequired)
        {
            return new(current, result);
        }

        if (current.Epoch != snapshot.Epoch)
        {
            return new(current, AuthenticationChanged());
        }

        if (snapshot.Token is { } previousToken &&
            (current.Token is null ||
            !UAuthTokenContinuity.IsContinuous(previousToken, current.Token)))
        {
            return new(current, AuthenticationChanged());
        }

        if (result.IsSuccess || result.ErrorCode is "refresh_not_due" or "token_changed")
        {
            return new(current);
        }

        if (result.Status == 429)
        {
            if (current.Token is { } token && !token.IsExpired(_clock.UtcNow))
            {
                return new(current);
            }

            // Cookie-only authentication may still be valid.
            if (current.Token is null && _refreshSchedule.IsAuthenticated(current))
            {
                return new(current);
            }
        }

        return new(current, result);
    }

    public async Task<UAuthTokenSnapshot?> RecoverAsync(UAuthTokenSnapshot rejected, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_options.Reactive || rejected.Token is null)
            return null;

        var current = _tokenStore.Capture();

        if (current.Epoch != rejected.Epoch)
            return null;

        // Another request already rotated the rejected token.
        if (CanReplay(rejected, current))
            return current;

        if (current.Generation != rejected.Generation)
            return null;

        var result = await _coordinator.RefreshIfCurrentAsync(UAuthRefreshTrigger.Reactive, rejected, ct);

        ct.ThrowIfCancellationRequested();

        current = _tokenStore.Capture();

        if (current.Epoch != rejected.Epoch)
            return null;

        if (!result.IsSuccess && result.ErrorCode != "token_changed")
        {
            return null;
        }

        return CanReplay(rejected, current)
            ? current
            : null;
    }

    private bool CanReplay(UAuthTokenSnapshot rejected, UAuthTokenSnapshot current)
    {
        return current.Epoch == rejected.Epoch &&
               current.Generation != rejected.Generation &&
               rejected.Token is not null &&
               current.Token is not null &&
               !current.Token.IsExpired(_clock.UtcNow) &&
               !string.Equals(current.Token.Token, rejected.Token.Token, StringComparison.Ordinal) &&
               UAuthTokenContinuity.IsContinuous(rejected.Token, current.Token);
    }

    private static RefreshResult AuthenticationChanged()
    {
        return new RefreshResult
        {
            IsSuccess = false,
            Status = 401,
            Outcome = RefreshOutcome.None,
            ErrorCode = "authentication_changed"
        };
    }
}
