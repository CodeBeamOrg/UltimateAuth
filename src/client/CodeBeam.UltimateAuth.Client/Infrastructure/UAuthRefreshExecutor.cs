using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Diagnostics;
using CodeBeam.UltimateAuth.Client.Errors;
using CodeBeam.UltimateAuth.Client.Events;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using System.Net;

namespace CodeBeam.UltimateAuth.Client.Infrastructure;

internal sealed class UAuthRefreshExecutor : IUAuthRefreshExecutor
{
    private readonly IUAuthRefreshTransport _transport;
    private readonly IUAuthClientEvents _events;
    private readonly IUAuthTokenStore _tokenStore;
    private readonly UAuthRefreshSchedule _refreshSchedule;
    private readonly UAuthClientDiagnostics _diagnostics;
    private readonly IClock _clock;

    private DateTimeOffset _refreshNotBefore;
    private RefreshResult? _refreshThrottle;
    private long? _refreshThrottleEpoch;
    private long? _noRotationEpoch;
    private string? _noRotationToken;
    private DateTimeOffset _noRotationNotBefore;
    private RefreshResult? _noRotationResult;

    public UAuthRefreshExecutor(
        IUAuthRefreshTransport transport,
        IUAuthClientEvents events,
        IUAuthTokenStore tokenStore,
        UAuthRefreshSchedule refreshSchedule,
        UAuthClientDiagnostics diagnostics,
        IClock clock)
    {
        _transport = transport;
        _events = events;
        _tokenStore = tokenStore;
        _refreshSchedule = refreshSchedule;
        _diagnostics = diagnostics;
        _clock = clock;
    }

    public async Task<RefreshResult> ExecuteAsync(UAuthRefreshTrigger trigger, UAuthTokenSnapshot expected)
    {
        if (!IsCurrent(expected))
        {
            return StaleRefresh();
        }

        var now = _clock.UtcNow;

        // Server-side rate limiting is scoped to the
        // current authentication lifecycle.
        if (_refreshThrottleEpoch != expected.Epoch)
        {
            _refreshThrottle = null;
            _refreshNotBefore = default;
            _refreshThrottleEpoch = expected.Epoch;
        }

        if (_refreshThrottle is not null && now < _refreshNotBefore)
        {
            return _refreshThrottle with
            {
                RetryAfter = _refreshNotBefore - now
            };
        }

        // A successful refresh without JWT rotation must
        // not create an automatic refresh loop.
        if (TryGetNoRotationResult(trigger, expected, now, out var deferred))
        {
            return deferred!;
        }

        if (!IsCurrent(expected))
        {
            return StaleRefresh();
        }

        _diagnostics.MarkRefreshAttempt(trigger);

        // Raw transport: never enters request recovery.
        var raw = await _transport.SendAsync(expected);

        ArgumentNullException.ThrowIfNull(raw);

        if (!IsCurrent(expected))
        {
            return StaleRefresh(raw.Status);
        }

        if (raw.Status == 429)
        {
            now = _clock.UtcNow;

            _refreshThrottle = new RefreshResult
            {
                Status = 429,
                IsSuccess = false,
                Outcome = RefreshOutcome.None,
                ErrorCode = "rate_limited",
                RetryAfter = UAuthRateLimit.ParseRetryAfter(
                    raw.RetryAfter,
                    now)
            };

            _refreshNotBefore = UAuthRateLimit.NotBefore(now, _refreshThrottle.RetryAfter);

            return _refreshThrottle;
        }

        _refreshThrottle = null;
        _refreshNotBefore = default;

        if (raw.Status == 401)
        {
            if (!IsCurrent(expected))
            {
                return StaleRefresh(raw.Status);
            }

            ClearNoRotationBackoff();

            if (trigger != UAuthRefreshTrigger.Recovery)
            {
                if (!_tokenStore.TryClear(expected))
                {
                    return StaleRefresh(raw.Status);
                }

                var clearedEpoch = unchecked(expected.Epoch + 1);

                _refreshSchedule.MarkUnauthenticated(expected.Epoch);

                _diagnostics.MarkRefreshReauthRequired();

                await _events.PublishAsync(
                    new UAuthStateEventArgs<long>(UAuthStateEvent.ReauthenticationRequired, UAuthStateEventHandlingMode.Patch, clearedEpoch));
            }

            return new RefreshResult
            {
                IsSuccess = false,
                Status = 401,
                Outcome = RefreshOutcome.ReauthRequired
            };
        }

        EnsureValidHttpStatus(raw);

        var outcome = RefreshOutcomeParser.Parse(raw.RefreshOutcome);

        var isSuccess = raw.Ok && raw.Status is >= 200 and < 300;

        var result = new RefreshResult
        {
            IsSuccess = isSuccess,
            Status = raw.Status,
            Outcome = outcome
        };

        if (!isSuccess)
        {
            return result;
        }

        var accessToken = UAuthLoginCompletion.ReadAccessToken(raw);

        if (accessToken is not null)
        {
            if (accessToken.IsExpired(_clock.UtcNow))
            {
                // Reject the invalid response without
                // destroying the existing credential.
                throw new UAuthProtocolException("Server returned an expired access token.");
            }

            if (expected.Token is { } previousToken && !UAuthTokenContinuity.IsContinuous(previousToken, accessToken))
            {
                return await RejectAuthenticationChangeAsync(expected);
            }

            var sameJwt =
                expected.Token is { Format: TokenFormat.Jwt } &&
                accessToken.Format == TokenFormat.Jwt &&
                string.Equals(expected.Token.Token, accessToken.Token, StringComparison.Ordinal);

            if (sameJwt)
            {
                // The same JWT cannot acquire a new
                // expiration merely through response metadata.
                if (expected.Token!.ExpiresAt != accessToken.ExpiresAt)
                {
                    throw new UAuthProtocolException("Server returned inconsistent expiration for the same access token.");
                }

                if (!IsCurrent(expected))
                {
                    return StaleRefresh(raw.Status);
                }
            }
            else
            {
                if (!_tokenStore.TryRotate(expected, accessToken))
                {
                    return StaleRefresh(raw.Status);
                }
            }
        }
        else if (!IsCurrent(expected))
        {
            return StaleRefresh(raw.Status);
        }

        var current = _tokenStore.Capture();

        if (current.Epoch != expected.Epoch)
        {
            return StaleRefresh(raw.Status);
        }

        _refreshSchedule.MarkRefreshed(expected);

        RecordOutcome(outcome);

        var jwtUnchanged =
            expected.Token is { Format: TokenFormat.Jwt } &&
            current.Token is { Format: TokenFormat.Jwt } &&
            string.Equals(expected.Token.Token, current.Token.Token, StringComparison.Ordinal);

        if (jwtUnchanged)
        {
            SetNoRotationBackoff(current, result);
        }
        else
        {
            ClearNoRotationBackoff();
        }

        return result;
    }

    private void RecordOutcome(RefreshOutcome outcome)
    {
        switch (outcome)
        {
            case RefreshOutcome.NoOp:
                _diagnostics.MarkRefreshNoOp();
                break;

            case RefreshOutcome.Touched:
                _diagnostics.MarkRefreshTouched();
                break;

            case RefreshOutcome.Rotated:
                _diagnostics.MarkRefreshRotated();
                break;

            case RefreshOutcome.ReauthRequired:
                _diagnostics.MarkRefreshReauthRequired();
                break;

            case RefreshOutcome.Success:
                _diagnostics.MarkRefreshSuccess();
                break;
        }
    }

    private static void EnsureValidHttpStatus(UAuthTransportResult raw)
    {
        if (raw.Status == 0)
        {
            throw new UAuthTransportException("Network error.");
        }

        if (raw.Status is >= 500 and <= 599)
        {
            throw new UAuthTransportException($"Server error {raw.Status}.", (HttpStatusCode)raw.Status);
        }

        if (raw.Status < 200 ||
            raw.Status is >= 300 and < 400 ||
            raw.Status >= 600)
        {
            throw new UAuthProtocolException($"Unexpected HTTP status code: {raw.Status}.");
        }
    }

    private bool IsCurrent(UAuthTokenSnapshot expected)
    {
        var current = _tokenStore.Capture();

        return current.Epoch == expected.Epoch && current.Generation == expected.Generation;
    }

    private static RefreshResult StaleRefresh(int status = 0)
    {
        return new RefreshResult
        {
            IsSuccess = false,
            Status = status,
            Outcome = RefreshOutcome.None,
            ErrorCode = "stale_refresh"
        };
    }

    private bool TryGetNoRotationResult(
        UAuthRefreshTrigger trigger,
        UAuthTokenSnapshot expected,
        DateTimeOffset now,
        out RefreshResult? result)
    {
        result = null;

        if (_noRotationResult is null)
        {
            return false;
        }

        if (_noRotationEpoch != expected.Epoch ||
            expected.Token is not { Format: TokenFormat.Jwt } token ||
            !string.Equals(_noRotationToken, token.Token, StringComparison.Ordinal))
        {
            ClearNoRotationBackoff();

            return false;
        }

        if (now >= _noRotationNotBefore)
        {
            ClearNoRotationBackoff();
            return false;
        }

        // Explicit refresh and authentication recovery must not be blocked by automatic refresh backoff.
        if (trigger is not (UAuthRefreshTrigger.Proactive or UAuthRefreshTrigger.Background))
        {
            return false;
        }

        if (token.IsExpired(now))
        {
            result = new RefreshResult
            {
                IsSuccess = false,
                Status = 401,
                Outcome = RefreshOutcome.None,
                ErrorCode = "access_token_not_rotated",
                RetryAfter = _noRotationNotBefore - now
            };

            return true;
        }

        // The previous refresh succeeded and the existing
        // JWT is still usable. Do not perform another request.
        result = _noRotationResult with
        {
            Outcome = RefreshOutcome.NoOp
        };

        return true;
    }

    private void SetNoRotationBackoff(UAuthTokenSnapshot snapshot, RefreshResult result)
    {
        _noRotationEpoch = snapshot.Epoch;
        _noRotationToken = snapshot.Token!.Token;
        _noRotationNotBefore = UAuthRateLimit.NotBefore(_clock.UtcNow, UAuthRefreshSchedule.JwtRetryInterval);

        _noRotationResult = result;
    }

    private void ClearNoRotationBackoff()
    {
        _noRotationEpoch = null;
        _noRotationToken = null;
        _noRotationNotBefore = default;
        _noRotationResult = null;
    }

    private async Task<RefreshResult> RejectAuthenticationChangeAsync(UAuthTokenSnapshot expected)
    {
        if (!_tokenStore.TryClear(expected))
        {
            return StaleRefresh(401);
        }

        ClearNoRotationBackoff();

        var clearedEpoch = unchecked(expected.Epoch + 1);

        _refreshSchedule.MarkUnauthenticated(expected.Epoch);

        _diagnostics.MarkRefreshReauthRequired();

        await _events.PublishAsync(
            new UAuthStateEventArgs<long>(UAuthStateEvent.ReauthenticationRequired, UAuthStateEventHandlingMode.Patch, clearedEpoch));

        return new RefreshResult
        {
            IsSuccess = false,
            Status = 401,
            Outcome = RefreshOutcome.ReauthRequired,
            ErrorCode = "authentication_changed"
        };
    }
}
