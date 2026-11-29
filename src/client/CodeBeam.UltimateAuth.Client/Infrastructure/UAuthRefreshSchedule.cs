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
        var snapshot = _tokenStore.Capture();

        lock (_sync)
        {
            if (_epoch == snapshot.Epoch)
                return;

            _epoch = snapshot.Epoch;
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

    public bool IsDue(UAuthTokenSnapshot snapshot)
    {
        var next = GetNextRefreshAt(snapshot);

        return next is not null && next.Value <= _clock.UtcNow;
    }

    public DateTimeOffset? GetNextRefreshAt(UAuthTokenSnapshot snapshot)
    {
        lock (_sync)
        {
            if (_epoch != snapshot.Epoch || _lastSuccessfulRefreshAt is null)
            {
                return null;
            }

            if (snapshot.Token is { Format: TokenFormat.Jwt } token)
            {
                return token.ExpiresAt - _options.RefreshBeforeExpiration;
            }

            return UAuthRateLimit.NotBefore(_lastSuccessfulRefreshAt.Value, Interval);
        }
    }
}
