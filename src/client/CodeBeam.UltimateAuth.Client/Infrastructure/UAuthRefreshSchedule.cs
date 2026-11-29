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

    public UAuthRefreshSchedule(IUAuthTokenStore tokenStore, IOptions<UAuthClientOptions> options, IClock clock)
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
                return;

            if (_epoch == expected.Epoch)
                return;

            _epoch = expected.Epoch;
            _lastSuccessfulRefreshAt = _clock.UtcNow;
        }
    }

    public void MarkUnauthenticated()
    {
        lock (_sync)
        {
            _epoch = null;
            _lastSuccessfulRefreshAt = null;
        }
    }

    public void MarkUnauthenticated(long expectedEpoch)
    {
        lock (_sync)
        {
            if (_epoch != expectedEpoch)
                return;

            _epoch = null;
            _lastSuccessfulRefreshAt = null;
        }
    }

    public void MarkRefreshed(UAuthTokenSnapshot expected)
    {
        lock (_sync)
        {
            var current = _tokenStore.Capture();

            if (current.Epoch != expected.Epoch)
                return;

            if (_epoch != expected.Epoch)
                return;

            _lastSuccessfulRefreshAt = _clock.UtcNow;
        }
    }

    public bool IsAuthenticated(UAuthTokenSnapshot snapshot)
    {
        lock (_sync)
        {
            return _epoch == snapshot.Epoch && _lastSuccessfulRefreshAt is not null;
        }
    }

    public bool IsDue(UAuthTokenSnapshot snapshot)
    {
        var next = GetNextRefreshAt(snapshot);

        return next is not null && next.Value <= _clock.UtcNow;
    }

    public DateTimeOffset? GetNextRefreshAt(UAuthTokenSnapshot snapshot)
    {
        lock (_sync)
        {
            if (snapshot.Token is { Format: TokenFormat.Jwt } token)
            {
                var threshold = _options.RefreshBeforeExpiration;

                if (_epoch == snapshot.Epoch && _lastSuccessfulRefreshAt is { } authenticatedAt)
                {
                    var lifetime = token.ExpiresAt - authenticatedAt;

                    if (lifetime <= TimeSpan.Zero)
                    {
                        return token.ExpiresAt;
                    }

                    if (threshold >= lifetime)
                    {
                        threshold = TimeSpan.FromTicks(lifetime.Ticks / 2);
                    }
                }

                return token.ExpiresAt - threshold;
            }

            if (_epoch != snapshot.Epoch || _lastSuccessfulRefreshAt is null)
            {
                return null;
            }

            return UAuthRateLimit.NotBefore(_lastSuccessfulRefreshAt.Value, Interval);
        }
    }
}
