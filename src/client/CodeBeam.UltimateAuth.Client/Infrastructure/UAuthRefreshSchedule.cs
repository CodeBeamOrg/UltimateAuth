using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Client.Infrastructure;

internal sealed class UAuthRefreshSchedule
{
    private readonly IUAuthTokenStore _tokenStore;
    private readonly UAuthClientAutoRefreshOptions _options;
    private readonly IClock _clock;

    private readonly object _sync = new();

    private long? _epoch;
    private DateTimeOffset? _lastSuccessfulRefreshAt;

    internal static TimeSpan JwtRetryInterval { get; } = TimeSpan.FromSeconds(10);
    private long? _jwtEpoch;
    private AccessToken? _scheduledJwt;
    private DateTimeOffset? _jwtRefreshAt;

    public UAuthRefreshSchedule(
        IUAuthTokenStore tokenStore,
        IOptions<UAuthClientOptions> options,
        IClock clock)
    {
        _tokenStore = tokenStore;
        _options = options.Value.AutoRefresh;
        _clock = clock;
    }

    public TimeSpan Interval => _options.Interval ?? TimeSpan.FromMinutes(5);

    public void MarkAuthenticated()
    {
        MarkAuthenticated(_tokenStore.Capture());
    }

    public void MarkAuthenticated(UAuthTokenSnapshot expected)
    {
        lock (_sync)
        {
            var current = _tokenStore.Capture();

            if (current.Epoch != expected.Epoch)
            {
                return;
            }

            if (_epoch != current.Epoch)
            {
                _epoch = current.Epoch;
                _lastSuccessfulRefreshAt = _clock.UtcNow;
            }

            UpdateJwtSchedule(current);
        }
    }

    public void MarkUnauthenticated()
    {
        lock (_sync)
        {
            _epoch = null;
            _lastSuccessfulRefreshAt = null;

            ClearJwtSchedule();
        }
    }

    public void MarkUnauthenticated(long expectedEpoch)
    {
        lock (_sync)
        {
            if (_epoch == expectedEpoch)
            {
                _epoch = null;
                _lastSuccessfulRefreshAt = null;
            }

            if (_jwtEpoch == expectedEpoch)
            {
                ClearJwtSchedule();
            }
        }
    }

    public void MarkRefreshed(UAuthTokenSnapshot expected)
    {
        lock (_sync)
        {
            var current = _tokenStore.Capture();

            if (current.Epoch != expected.Epoch)
            {
                return;
            }

            if (_epoch == expected.Epoch)
            {
                _lastSuccessfulRefreshAt = _clock.UtcNow;
            }

            UpdateJwtSchedule(current);
        }
    }

    public bool IsAuthenticated(UAuthTokenSnapshot snapshot)
    {
        lock (_sync)
        {
            var current = _tokenStore.Capture();

            return current.Epoch == snapshot.Epoch &&
                   _epoch == snapshot.Epoch &&
                   _lastSuccessfulRefreshAt is not null;
        }
    }

    public bool IsDue(UAuthTokenSnapshot snapshot)
    {
        var next = GetNextRefreshAt(snapshot);

        return next is not null &&
               next.Value <= _clock.UtcNow;
    }

    public DateTimeOffset? GetNextRefreshAt(
        UAuthTokenSnapshot snapshot)
    {
        lock (_sync)
        {
            var current = _tokenStore.Capture();

            if (current.Epoch != snapshot.Epoch ||
                current.Generation != snapshot.Generation)
            {
                return null;
            }

            if (current.Token is { Format: TokenFormat.Jwt })
            {
                UpdateJwtSchedule(current);

                return _jwtRefreshAt;
            }

            if (_epoch != current.Epoch ||
                _lastSuccessfulRefreshAt is null)
            {
                return null;
            }

            return UAuthRateLimit.NotBefore(
                _lastSuccessfulRefreshAt.Value,
                Interval);
        }
    }

    private void UpdateJwtSchedule(UAuthTokenSnapshot snapshot)
    {
        if (snapshot.Token is not { Format: TokenFormat.Jwt } token)
        {
            ClearJwtSchedule();

            return;
        }

        // The schedule belongs to the credential itself,
        // not to the last successful refresh operation.
        if (_jwtEpoch == snapshot.Epoch &&
            _scheduledJwt is not null &&
            _scheduledJwt.ExpiresAt == token.ExpiresAt &&
            string.Equals(
                _scheduledJwt.Token,
                token.Token,
                StringComparison.Ordinal))
        {
            return;
        }

        var now = _clock.UtcNow;

        var remainingLifetime = token.ExpiresAt - now;

        var threshold = _options.RefreshBeforeExpiration;

        _jwtEpoch = snapshot.Epoch;
        _scheduledJwt = token;

        if (remainingLifetime <= TimeSpan.Zero)
        {
            _jwtRefreshAt = token.ExpiresAt;

            return;
        }

        // Prevent immediately refreshing a short-lived JWT
        // when the configured threshold exceeds its lifetime.
        if (threshold >= remainingLifetime)
        {
            threshold = TimeSpan.FromTicks(
                remainingLifetime.Ticks / 2);
        }

        _jwtRefreshAt = token.ExpiresAt - threshold;
    }

    internal DateTimeOffset GetRetryAt(UAuthTokenSnapshot snapshot)
    {
        var now = _clock.UtcNow;

        var retryInterval =
            snapshot.Token is { Format: TokenFormat.Jwt }
                ? JwtRetryInterval
                : Interval;

        return UAuthRateLimit.NotBefore(now, retryInterval);
    }

    internal DateTimeOffset? GetNextRefreshEligibleAt()
    {
        lock (_sync)
        {
            var current = _tokenStore.Capture();

            if (current.Token is { Format: TokenFormat.Jwt } token)
            {
                // Diagnostics must not initialize or modify the credential's refresh schedule.
                if (_jwtEpoch != current.Epoch ||
                    _scheduledJwt is null ||
                    _scheduledJwt.ExpiresAt != token.ExpiresAt ||
                    !string.Equals(_scheduledJwt.Token, token.Token, StringComparison.Ordinal))
                {
                    return null;
                }

                return _jwtRefreshAt;
            }

            if (_epoch != current.Epoch || _lastSuccessfulRefreshAt is null)
            {
                return null;
            }

            return UAuthRateLimit.NotBefore(_lastSuccessfulRefreshAt.Value, Interval);
        }
    }

    private void ClearJwtSchedule()
    {
        _jwtEpoch = null;
        _scheduledJwt = null;
        _jwtRefreshAt = null;
    }
}
