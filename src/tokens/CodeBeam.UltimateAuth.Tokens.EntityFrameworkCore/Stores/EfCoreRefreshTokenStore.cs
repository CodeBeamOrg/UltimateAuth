using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using Microsoft.EntityFrameworkCore;

namespace CodeBeam.UltimateAuth.Tokens.EntityFrameworkCore;

internal sealed class EfCoreRefreshTokenStore<TDbContext> : IRefreshTokenStore where TDbContext : DbContext
{
    private readonly TDbContext _db;
    private readonly TenantKey _tenant;
    private bool _inTransaction;

    public EfCoreRefreshTokenStore(TDbContext db, TenantExecutionContext tenant)
    {
        _db = db;
        _tenant = tenant.Tenant;
    }

    private DbSet<RefreshTokenProjection> DbSet => _db.Set<RefreshTokenProjection>();

    // TODO: Review execution strategy retries and commit-unknown scenarios.
    // Ensure failed transaction attempts do not retain stale tracked entities and evaluate recovery when the database commit succeeds but the client does not receive the replacement refresh token.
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

        // Participate in the transaction owned by the atomic executor.
        if (_db.Database.CurrentTransaction is not null)
            return await ExecuteCoreAsync(action, ct);

        var strategy = _db.Database.CreateExecutionStrategy();

        return await strategy.ExecuteAsync(async () =>
        {
            await using var transaction =
                await _db.Database.BeginTransactionAsync(ct);

            try
            {
                var result = await ExecuteCoreAsync(action, ct);

                await transaction.CommitAsync(ct);

                return result;
            }
            catch
            {
                await transaction.RollbackAsync(CancellationToken.None);
                throw;
            }
        });
    }

    private async Task<TResult> ExecuteCoreAsync<TResult>(Func<CancellationToken, Task<TResult>> action, CancellationToken ct)
    {
        if (_inTransaction)
            throw new InvalidOperationException("A refresh token store execution is already active.");

        _inTransaction = true;

        try
        {
            var result = await action(ct);

            await _db.SaveChangesAsync(ct);

            return result;
        }
        finally
        {
            _inTransaction = false;
        }
    }

    private void EnsureTransaction()
    {
        if (!_inTransaction)
            throw new InvalidOperationException("Operation must be executed inside ExecuteAsync.");
    }

    public Task StoreAsync(RefreshToken token, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        EnsureTransaction();

        if (token.Tenant != _tenant)
            throw new UAuthValidationException("Tenant mismatch.");

        DbSet.Add(token.ToProjection());

        return Task.CompletedTask;
    }

    public async Task<RefreshToken?> FindByHashAsync(string tokenHash, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var p = await DbSet
            .AsNoTracking()
            .SingleOrDefaultAsync(
                x => x.Tenant == _tenant &&
                     x.TokenHash == tokenHash,
                ct);

        return p?.ToDomain();
    }

    public async Task<bool> TryConsumeAsync(string tokenHash, DateTimeOffset consumedAt, string replacedByTokenHash, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        EnsureTransaction();

        var affected = await DbSet
            .Where(x =>
                x.Tenant == _tenant &&
                x.TokenHash == tokenHash &&
                x.RevokedAt == null)
            .ExecuteUpdateAsync(
                x => x
                    .SetProperty(
                        t => t.RevokedAt,
                        consumedAt)
                    .SetProperty(
                        t => t.ReplacedByTokenHash,
                        replacedByTokenHash),
                ct);

        return affected == 1;
    }

    public Task RevokeAsync(string tokenHash, DateTimeOffset revokedAt, string? replacedByTokenHash = null, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        EnsureTransaction();

        var query = DbSet
            .Where(x =>
                x.Tenant == _tenant &&
                x.TokenHash == tokenHash &&
                x.RevokedAt == null);

        if (replacedByTokenHash is null)
        {
            return query.ExecuteUpdateAsync(
                x => x.SetProperty(t => t.RevokedAt, revokedAt),
                ct);
        }

        return query.ExecuteUpdateAsync(
            x => x
                .SetProperty(t => t.RevokedAt, revokedAt)
                .SetProperty(t => t.ReplacedByTokenHash, replacedByTokenHash),
            ct);
    }

    public Task RevokeBySessionAsync(AuthSessionId sessionId, DateTimeOffset revokedAt, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        EnsureTransaction();

        return DbSet
            .Where(x =>
                x.Tenant == _tenant &&
                x.SessionId == sessionId &&
                x.RevokedAt == null)
            .ExecuteUpdateAsync(
                x => x.SetProperty(t => t.RevokedAt, revokedAt),
                ct);
    }

    public Task RevokeBySessionChainAsync(SessionChainId chainId, DateTimeOffset revokedAt, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        EnsureTransaction();

        return DbSet
            .Where(x =>
                x.Tenant == _tenant &&
                x.SessionChainId == chainId &&
                x.RevokedAt == null)
            .ExecuteUpdateAsync(
                x => x.SetProperty(t => t.RevokedAt, revokedAt),
                ct);
    }

    public Task RevokeByRefreshChainAsync(RefreshChainId refreshChainId, DateTimeOffset revokedAt, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        EnsureTransaction();

        return DbSet
            .Where(x =>
                x.Tenant == _tenant &&
                x.RefreshChainId == refreshChainId.Value &&
                x.RevokedAt == null)
            .ExecuteUpdateAsync(
                x => x.SetProperty(
                    t => t.RevokedAt,
                    revokedAt),
                ct);
    }

    public Task RevokeAllForUserAsync(UserKey userKey, DateTimeOffset revokedAt, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        EnsureTransaction();

        return DbSet
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.RevokedAt == null)
            .ExecuteUpdateAsync(
                x => x.SetProperty(t => t.RevokedAt, revokedAt),
                ct);
    }

    public Task PurgeByUserAsync(UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        EnsureTransaction();

        return DbSet
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey)
            .ExecuteDeleteAsync(ct);
    }
}
