using System.Collections.Concurrent;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.InMemory;

namespace CodeBeam.UltimateAuth.Tokens.InMemory;

internal sealed class InMemoryRefreshTokenStore : IRefreshTokenStore
{
    private readonly TenantKey _tenant;
    private readonly SemaphoreSlim _tx = new(1, 1);

    private readonly ConcurrentDictionary<(TenantKey, string), RefreshToken> _tokens = new();

    private readonly InMemoryAtomicContextAccessor _atomicContext;

    public InMemoryRefreshTokenStore(TenantKey tenant, InMemoryAtomicContextAccessor atomicContext)
    {
        _tenant = tenant;
        _atomicContext = atomicContext;
    }

    public Task ExecuteAsync(Func<CancellationToken, Task> action, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(action);

        return ExecuteAsync<object?>(
            async innerCt =>
            {
                await action(innerCt);
                return null;
            },
            ct);
    }

    public async Task<TResult> ExecuteAsync<TResult>(Func<CancellationToken, Task<TResult>> action, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(action);
        ct.ThrowIfCancellationRequested();

        await _tx.WaitAsync(ct);

        var snapshot = _tokens.ToDictionary(pair => pair.Key, pair => pair.Value);

        try
        {
            var result = await action(ct);

            ct.ThrowIfCancellationRequested();

            if (_atomicContext.Current is { } atomic)
            {
                atomic.RegisterRollback(() =>
                {
                    _tx.Wait();

                    try
                    {
                        RestoreSnapshot(snapshot);
                    }
                    finally
                    {
                        _tx.Release();
                    }
                });
            }

            return result;
        }
        catch
        {
            RestoreSnapshot(snapshot);
            throw;
        }
        finally
        {
            _tx.Release();
        }
    }

    public Task StoreAsync(RefreshToken token, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (token.Tenant != _tenant)
            throw new UAuthValidationException("Tenant mismatch.");

        _tokens[(_tenant, token.TokenHash)] = token;

        return Task.CompletedTask;
    }

    public Task<RefreshToken?> FindByHashAsync(string tokenHash, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        _tokens.TryGetValue((_tenant, tokenHash), out var token);

        return Task.FromResult(token);
    }

    public Task<bool> TryConsumeAsync(string tokenHash, DateTimeOffset consumedAt, string replacedByTokenHash, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var key = (_tenant, tokenHash);

        if (!_tokens.TryGetValue(key, out var token) || token.IsRevoked)
        {
            return Task.FromResult(false);
        }

        _tokens[key] = token.Revoke(consumedAt, replacedByTokenHash);

        return Task.FromResult(true);
    }

    public Task RevokeAsync(string tokenHash, DateTimeOffset revokedAt, string? replacedByTokenHash = null, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var key = (_tenant, tokenHash);

        if (_tokens.TryGetValue(key, out var token) && !token.IsRevoked)
        {
            _tokens[key] = token.Revoke(revokedAt, replacedByTokenHash);
        }

        return Task.CompletedTask;
    }

    public Task RevokeBySessionAsync(AuthSessionId sessionId, DateTimeOffset revokedAt, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        RevokeMatching(token => token.SessionId == sessionId, revokedAt);

        return Task.CompletedTask;
    }

    public Task RevokeBySessionChainAsync(SessionChainId chainId, DateTimeOffset revokedAt, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        RevokeMatching(token => token.SessionChainId == chainId, revokedAt);

        return Task.CompletedTask;
    }

    public Task RevokeByRefreshChainAsync(RefreshChainId refreshChainId, DateTimeOffset revokedAt, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        RevokeMatching(token => token.RefreshChainId == refreshChainId, revokedAt);

        return Task.CompletedTask;
    }

    public Task RevokeAllForUserAsync(UserKey userKey, DateTimeOffset revokedAt, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        RevokeMatching(token => token.UserKey == userKey, revokedAt);

        return Task.CompletedTask;
    }

    public Task PurgeByUserAsync(UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        foreach (var entry in _tokens.ToArray())
        {
            if (entry.Key.Item1 != _tenant)
                continue;

            if (entry.Value.UserKey != userKey)
                continue;

            _tokens.TryRemove(entry);
        }

        return Task.CompletedTask;
    }

    private void RevokeMatching(Func<RefreshToken, bool> predicate, DateTimeOffset revokedAt)
    {
        foreach (var (key, token) in _tokens.ToArray())
        {
            if (key.Item1 != _tenant || token.IsRevoked || !predicate(token))
            {
                continue;
            }

            _tokens[key] = token.Revoke(revokedAt);
        }
    }

    private void RestoreSnapshot(Dictionary<(TenantKey, string), RefreshToken> snapshot)
    {
        foreach (var key in _tokens.Keys.ToArray())
        {
            if (key.Item1 == _tenant)
            {
                _tokens.TryRemove(key, out _);
            }
        }

        foreach (var (key, token) in snapshot)
        {
            _tokens[key] = token;
        }
    }
}
