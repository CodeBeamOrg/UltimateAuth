using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using System.Data;

namespace CodeBeam.UltimateAuth.Sessions.EntityFrameworkCore;

internal sealed class EfCoreSessionStore<TDbContext> : ISessionStore where TDbContext : DbContext
{
    private readonly TDbContext _db;
    private readonly TenantKey _tenant;
    private bool _inExecution;

    public EfCoreSessionStore(TDbContext db, TenantExecutionContext tenant)
    {
        _db = db;
        _tenant = tenant.Tenant;
    }

    private DbSet<SessionProjection> DbSetSession => _db.Set<SessionProjection>();
    private DbSet<SessionChainProjection> DbSetChain => _db.Set<SessionChainProjection>();
    private DbSet<SessionRootProjection> DbSetRoot => _db.Set<SessionRootProjection>();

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

        // Participate in the existing transaction.
        if (_db.Database.CurrentTransaction is not null)
        {
            return await ExecuteCoreAsync(action, ct);
        }

        var strategy = _db.Database.CreateExecutionStrategy();

        return await strategy.ExecuteAsync(async () =>
        {
            await using var transaction = await _db.Database.BeginTransactionAsync(IsolationLevel.RepeatableRead, ct);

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
        if (_inExecution)
            throw new InvalidOperationException("A session store execution is already active.");

        _inExecution = true;

        try
        {
            var result = await action(ct);

            await _db.SaveChangesAsync(ct);

            return result;
        }
        catch (DbUpdateConcurrencyException)
        {
            throw new UAuthConcurrencyException("concurrency_conflict");
        }
        finally
        {
            _inExecution = false;
        }
    }

    public async Task<TResult> ExecuteAdmissionAsync<TResult>(Func<CancellationToken, Task<TResult>> action, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(action);
        ct.ThrowIfCancellationRequested();

        if (_db.Database.CurrentTransaction is { } current)
        {
            if (current.GetDbTransaction().IsolationLevel != IsolationLevel.Serializable)
            {
                throw new InvalidOperationException("Device admission requires a serializable transaction.");
            }

            return await ExecuteCoreAsync(action, ct);
        }

        var strategy = _db.Database.CreateExecutionStrategy();

        return await strategy.ExecuteAsync(async () =>
        {
            await using var transaction = await _db.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct);

            try
            {
                var result = await ExecuteCoreAsync(action, ct);
                await transaction.CommitAsync(ct);

                return result;
            }
            catch
            {
                try
                {
                    await transaction.RollbackAsync(CancellationToken.None);
                }
                finally
                {
                    _db.ChangeTracker.Clear();
                }

                throw;
            }
        });
    }

    public async Task<UAuthSession?> GetSessionAsync(AuthSessionId sessionId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var local = DbSetSession.Local.FirstOrDefault(x => x.Tenant == _tenant && x.SessionId == sessionId);

        if (local != null)
            return local.ToDomain();

        var projection = await DbSetSession
            .AsNoTracking()
            .SingleOrDefaultAsync(x => x.Tenant == _tenant && x.SessionId == sessionId);

        return projection?.ToDomain();
    }

    public async Task SaveSessionAsync(UAuthSession session, long expectedVersion, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        var projection = DbSetSession.Local.FirstOrDefault(x => x.Tenant == _tenant && x.SessionId == session.SessionId);

        if (projection == null)
        {
            projection = await DbSetSession.SingleOrDefaultAsync(x => x.Tenant == _tenant && x.SessionId == session.SessionId, ct);
        }

        if (projection is null)
            throw new UAuthNotFoundException("session_not_found");

        if (projection.Version != expectedVersion)
            throw new UAuthConcurrencyException("session_concurrency_conflict");

        session.UpdateProjection(projection);
        projection.Version++;
    }

    public async Task CreateSessionAsync(UAuthSession session, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (session.Tenant != _tenant)
            throw new InvalidOperationException("Tenant mismatch.");

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        if (session.Version != 0)
            throw new InvalidOperationException("New session must have version 0.");

        var exists = await _db.Set<SessionProjection>().AnyAsync(x => x.Tenant == _tenant && x.SessionId == session.SessionId, ct);

        if (exists)
            throw new UAuthConcurrencyException("session_already_exists");

        var projection = session.ToProjection();
        DbSetSession.Add(projection);
    }

    public async Task<bool> RevokeSessionAsync(AuthSessionId sessionId, DateTimeOffset at, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        var projection = await DbSetSession.SingleOrDefaultAsync(x => x.Tenant == _tenant && x.SessionId == sessionId, ct);

        if (projection is null || projection.RevokedAt is not null)
            return false;

        var domain = projection.ToDomain().Revoke(at);
        domain.UpdateProjection(projection);
        projection.Version++;

        var chain = await DbSetChain
            .SingleOrDefaultAsync(
                x => x.Tenant == _tenant &&
                     x.ChainId == projection.ChainId,
                ct);

        if (chain?.ActiveSessionId == sessionId)
        {
            chain.ActiveSessionId = null;
            chain.LastSeenAt = at;
            chain.Version++;
        }

        return true;
    }

    public async Task RevokeAllSessionsAsync(UserKey user, DateTimeOffset at, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        var chains = await DbSetChain
            .Where(x => x.Tenant == _tenant && x.UserKey == user)
            .ToListAsync(ct);

        var chainIds = chains.Select(x => x.ChainId).ToList();

        var sessions = await DbSetSession
            .Where(x => x.Tenant == _tenant && chainIds.Contains(x.ChainId))
            .ToListAsync(ct);

        foreach (var sessionProjection in sessions)
        {
            if (sessionProjection.RevokedAt is not null)
                continue;

            var domain = sessionProjection.ToDomain().Revoke(at);
            domain.UpdateProjection(sessionProjection);
            sessionProjection.Version++;
        }

        foreach (var chainProjection in chains)
        {
            if (chainProjection.ActiveSessionId is null)
                continue;

            var domain = chainProjection.ToDomain().DetachSession(at);

            domain.UpdateProjection(chainProjection);
            chainProjection.Version++;
        }
    }

    public async Task RevokeOtherSessionsAsync(UserKey user, SessionChainId keepChain, DateTimeOffset at, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        var preservedChainExists = await DbSetChain.AnyAsync(
            x =>
                x.Tenant == _tenant &&
                x.UserKey == user &&
                x.ChainId == keepChain,
            ct);

        if (!preservedChainExists)
            throw new UAuthNotFoundException("session_chain_not_found");

        var chains = await DbSetChain
            .Where(x => x.Tenant == _tenant && x.UserKey == user && x.ChainId != keepChain)
            .ToListAsync(ct);

        var chainIds = chains.Select(x => x.ChainId).ToList();

        var sessions = await DbSetSession
            .Where(x => x.Tenant == _tenant && chainIds.Contains(x.ChainId))
            .ToListAsync(ct);

        foreach (var sessionProjection in sessions)
        {
            if (sessionProjection.RevokedAt is not null)
                continue;

            var domain = sessionProjection.ToDomain().Revoke(at);
            domain.UpdateProjection(sessionProjection);
            sessionProjection.Version++;
        }

        foreach (var chainProjection in chains)
        {
            if (chainProjection.ActiveSessionId is null)
                continue;

            var domain = chainProjection.ToDomain().DetachSession(at);

            domain.UpdateProjection(chainProjection);
            chainProjection.Version++;
        }
    }

    public async Task<UAuthSessionChain?> GetChainAsync(SessionChainId chainId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var local = DbSetChain.Local.FirstOrDefault(x => x.Tenant == _tenant && x.ChainId == chainId);

        if (local is not null)
            return local.ToDomain();

        var projection = await DbSetChain
            .AsNoTracking()
            .SingleOrDefaultAsync(x => x.Tenant == _tenant && x.ChainId == chainId, ct);

        return projection?.ToDomain();
    }

    public async Task<UAuthSessionChain?> GetChainByDeviceAsync(UserKey userKey, DeviceId deviceId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var local = DbSetChain.Local
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.RevokedAt == null &&
                x.DeviceId == deviceId)
            .FirstOrDefault();

        if (local != null)
            return local.ToDomain();

        var projection = await DbSetChain
            .AsNoTracking()
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.RevokedAt == null &&
                x.DeviceId == deviceId)
            .FirstOrDefaultAsync(ct);

        return projection?.ToDomain();
    }

    public async Task SaveChainAsync(UAuthSessionChain chain, long expectedVersion, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        var projection = DbSetChain.Local.FirstOrDefault(x => x.Tenant == _tenant && x.ChainId == chain.ChainId);

        if (projection is null)
        {
            projection = await DbSetChain
                .SingleOrDefaultAsync(x => x.Tenant == _tenant && x.ChainId == chain.ChainId, ct);
        }

        if (projection is null)
            throw new UAuthNotFoundException("chain_not_found");

        if (projection.Version != expectedVersion)
            throw new UAuthConcurrencyException("chain_concurrency_conflict");

        chain.UpdateProjection(projection);
        projection.Version++;
    }

    public async Task CreateChainAsync(UAuthSessionChain chain, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (chain.Tenant != _tenant)
            throw new InvalidOperationException("Tenant mismatch.");

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        if (chain.Version != 0)
            throw new InvalidOperationException("New chain must have version 0.");

        var exists =
            DbSetChain.Local.Any(x =>
                x.Tenant == _tenant &&
                x.ChainId == chain.ChainId);

        if (!exists)
        {
            exists = await DbSetChain
                .AsNoTracking()
                .AnyAsync(
                    x => x.Tenant == _tenant &&
                         x.ChainId == chain.ChainId,
                    ct);
        }

        if (exists)
            throw new UAuthConcurrencyException("chain_already_exists");

        DbSetChain.Add(chain.ToProjection());
    }

    public async Task RevokeChainAsync(SessionChainId chainId, DateTimeOffset at, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        var projection = await DbSetChain
            .SingleOrDefaultAsync(x => x.Tenant == _tenant && x.ChainId == chainId, ct);

        if (projection is null || projection.RevokedAt is not null)
            return;

        var domain = projection.ToDomain().Revoke(at);
        domain.UpdateProjection(projection);
        projection.Version++;
    }

    public async Task LogoutChainAsync(SessionChainId chainId, DateTimeOffset at, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        var chainProjection = await DbSetChain
            .SingleOrDefaultAsync(x => x.Tenant == _tenant && x.ChainId == chainId, ct);

        if (chainProjection is null || chainProjection.RevokedAt is not null)
            return;

        var sessions = await DbSetSession
            .Where(x => x.Tenant == _tenant && x.ChainId == chainId)
            .ToListAsync(ct);

        foreach (var sessionProjection in sessions)
        {
            if (sessionProjection.RevokedAt is not null)
                continue;

            var domain = sessionProjection.ToDomain().Revoke(at);

            domain.UpdateProjection(sessionProjection);
            sessionProjection.Version++;
        }

        if (chainProjection.ActiveSessionId is not null)
        {
            var domain = chainProjection.ToDomain().DetachSession(at);
            domain.UpdateProjection(chainProjection);
            chainProjection.Version++;
        }
    }

    public async Task RevokeOtherChainsAsync(UserKey userKey, SessionChainId currentChainId, DateTimeOffset at, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        var projections = await DbSetChain
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.ChainId != currentChainId &&
                x.RevokedAt == null)
            .ToListAsync(ct);

        foreach (var projection in projections)
        {
            var domain = projection.ToDomain().Revoke(at);
            domain.UpdateProjection(projection);
            projection.Version++;
        }
    }

    public async Task RevokeAllChainsAsync(UserKey userKey, DateTimeOffset at, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        var projections = await DbSetChain
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.RevokedAt == null)
            .ToListAsync(ct);

        foreach (var projection in projections)
        {
            var domain = projection.ToDomain().Revoke(at);
            domain.UpdateProjection(projection);
            projection.Version++;
        }
    }

    public async Task<AuthSessionId?> GetActiveSessionIdAsync(SessionChainId chainId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        return await DbSetChain
            .AsNoTracking()
            .Where(x => x.Tenant == _tenant && x.ChainId == chainId)
            .Select(x => x.ActiveSessionId)
            .SingleOrDefaultAsync();
    }

    public async Task SetActiveSessionIdAsync(SessionChainId chainId, AuthSessionId sessionId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        var projection = DbSetChain.Local.FirstOrDefault(x => x.Tenant == _tenant && x.ChainId == chainId);

        if (projection is null)
        {
            projection = await DbSetChain.SingleOrDefaultAsync(x => x.Tenant == _tenant && x.ChainId == chainId, ct);
        }

        if (projection is null)
            throw new UAuthNotFoundException("chain_not_found");

        projection.ActiveSessionId = sessionId;
        projection.Version++;
    }

    public async Task<UAuthSessionRoot?> GetActiveRootByUserAsync(UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var local = DbSetRoot.Local
            .SingleOrDefault(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.RevokedAt == null);

        if (local is not null)
            return local.ToDomain();

        var projection = await DbSetRoot
            .AsNoTracking()
            .SingleOrDefaultAsync(
                x =>
                    x.Tenant == _tenant &&
                    x.UserKey == userKey &&
                    x.RevokedAt == null,
                ct);

        return projection?.ToDomain();
    }

    public async Task SaveRootAsync(UAuthSessionRoot root, long expectedVersion, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (root.Tenant != _tenant)
            throw new UAuthValidationException("Tenant mismatch.");

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        var projection = DbSetRoot.Local
            .SingleOrDefault(x =>
                x.Tenant == _tenant &&
                x.RootId == root.RootId);

        if (projection is null)
        {
            projection = await DbSetRoot
                .SingleOrDefaultAsync(
                    x =>
                        x.Tenant == _tenant &&
                        x.RootId == root.RootId,
                    ct);
        }

        if (projection is null)
            throw new UAuthNotFoundException("root_not_found");

        if (projection.Version != expectedVersion)
            throw new UAuthConcurrencyException("root_concurrency_conflict");

        root.UpdateProjection(projection);
        projection.Version++;
    }

    public async Task CreateRootAsync(UAuthSessionRoot root, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (root.Tenant != _tenant)
            throw new UAuthValidationException("Tenant mismatch.");

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        if (root.Version != 0)
            throw new UAuthValidationException("New root must have version 0.");

        if (root.IsRevoked)
            throw new UAuthValidationException("New root cannot already be revoked.");

        var rootIdExists =
            DbSetRoot.Local.Any(x =>
                x.Tenant == _tenant &&
                x.RootId == root.RootId);

        if (!rootIdExists)
        {
            rootIdExists = await DbSetRoot
                .AsNoTracking()
                .AnyAsync(
                    x =>
                        x.Tenant == _tenant &&
                        x.RootId == root.RootId,
                    ct);
        }

        if (rootIdExists)
            throw new UAuthConflictException("session_root_already_exists");

        var activeRootExists =
            DbSetRoot.Local.Any(x =>
                x.Tenant == _tenant &&
                x.UserKey == root.UserKey &&
                x.RevokedAt == null);

        if (!activeRootExists)
        {
            activeRootExists = await DbSetRoot
                .AsNoTracking()
                .AnyAsync(
                    x =>
                        x.Tenant == _tenant &&
                        x.UserKey == root.UserKey &&
                        x.RevokedAt == null,
                    ct);
        }

        if (activeRootExists)
            throw new UAuthConflictException("active_session_root_already_exists");

        DbSetRoot.Add(root.ToProjection());
    }

    public async Task RevokeRootAsync(UserKey userKey, DateTimeOffset at, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        var projection = DbSetRoot.Local
            .SingleOrDefault(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.RevokedAt == null);

        if (projection is null)
        {
            projection = await DbSetRoot
                .SingleOrDefaultAsync(
                    x =>
                        x.Tenant == _tenant &&
                        x.UserKey == userKey &&
                        x.RevokedAt == null,
                    ct);
        }

        if (projection is null)
            return;

        var domain = projection.ToDomain().Revoke(at);

        domain.UpdateProjection(projection);
        projection.Version++;
    }

    public async Task<SessionChainId?> GetChainIdBySessionAsync(AuthSessionId sessionId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        return await DbSetSession
            .AsNoTracking()
            .Where(x => x.Tenant == _tenant && x.SessionId == sessionId)
            .Select(x => (SessionChainId?)x.ChainId)
            .SingleOrDefaultAsync();
    }

    public async Task<IReadOnlyList<UAuthSessionChain>> GetChainsByUserAsync(UserKey userKey, bool includeHistoricalRoots = false, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var rootsQuery = DbSetRoot.AsNoTracking().Where(x => x.Tenant == _tenant && x.UserKey == userKey);

        if (!includeHistoricalRoots)
        {
            rootsQuery = rootsQuery.Where(x => x.RevokedAt == null);
        }

        var rootIds = await rootsQuery.Select(r => r.RootId).ToListAsync();

        if (rootIds.Count == 0)
            return Array.Empty<UAuthSessionChain>();

        var projections = await DbSetChain.AsNoTracking().Where(x => x.Tenant == _tenant && rootIds.Contains(x.RootId)).ToListAsync();
        return projections.Select(c => c.ToDomain()).ToList();
    }

    public async Task<IReadOnlyList<UAuthSessionChain>> GetChainsByRootAsync(SessionRootId rootId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var projections = await DbSetChain
            .AsNoTracking()
            .Where(x => x.Tenant == _tenant && x.RootId == rootId)
            .ToListAsync();

        return projections.Select(x => x.ToDomain()).ToList();
    }

    public async Task<IReadOnlyList<UAuthSession>> GetSessionsByChainAsync(SessionChainId chainId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var projections = await DbSetSession
            .AsNoTracking()
            .Where(x => x.Tenant == _tenant && x.ChainId == chainId)
            .ToListAsync();

        return projections.Select(x => x.ToDomain()).ToList();
    }

    public async Task<UAuthSessionRoot?> GetRootByIdAsync(SessionRootId rootId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var projection = await DbSetRoot.AsNoTracking().SingleOrDefaultAsync(x => x.Tenant == _tenant && x.RootId == rootId, ct);
        return projection?.ToDomain();
    }

    public async Task RemoveSessionAsync(AuthSessionId sessionId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        var projection = await DbSetSession.SingleOrDefaultAsync(x => x.Tenant == _tenant && x.SessionId == sessionId, ct);

        if (projection is null)
            return;

        var chain = await DbSetChain
            .SingleOrDefaultAsync(
                x => x.Tenant == _tenant &&
                     x.ChainId == projection.ChainId,
                ct);

        if (chain?.ActiveSessionId == sessionId)
        {
            chain.ActiveSessionId = null;

            // Remove has no DateTimeOffset parameter.
            // Don't introduce DateTimeOffset.UtcNow here merely to update LastSeenAt.
            chain.Version++;
        }

        DbSetSession.Remove(projection);
    }

    public async Task RevokeChainCascadeAsync(SessionChainId chainId, DateTimeOffset at, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        var chainProjection = await DbSetChain
            .SingleOrDefaultAsync(x => x.Tenant == _tenant && x.ChainId == chainId, ct);

        if (chainProjection is null)
            return;

        var sessionProjections = await DbSetSession
            .Where(x => x.Tenant == _tenant && x.ChainId == chainId && x.RevokedAt == null)
            .ToListAsync(ct);

        foreach (var sessionProjection in sessionProjections)
        {
            var revoked = sessionProjection.ToDomain().Revoke(at);
            revoked.UpdateProjection(sessionProjection);
            sessionProjection.Version++;
        }

        if (chainProjection.RevokedAt is null)
        {
            var revokedChain = chainProjection.ToDomain().Revoke(at);
            revokedChain.UpdateProjection(chainProjection);
            chainProjection.Version++;
        }
    }

    public async Task RevokeRootCascadeAsync(UserKey userKey, DateTimeOffset at, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_inExecution)
            throw new InvalidOperationException(
                "Must be called inside ExecuteAsync");

        var rootProjection = DbSetRoot.Local
            .SingleOrDefault(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.RevokedAt == null);

        if (rootProjection is null)
        {
            rootProjection = await DbSetRoot
                .SingleOrDefaultAsync(
                    x =>
                        x.Tenant == _tenant &&
                        x.UserKey == userKey &&
                        x.RevokedAt == null,
                    ct);
        }

        if (rootProjection is null)
            return;

        var chainProjections = await DbSetChain
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.RootId == rootProjection.RootId)
            .ToListAsync(ct);

        var chainIds = chainProjections
            .Select(x => x.ChainId)
            .ToList();

        var sessionProjections = await DbSetSession
            .Where(x =>
                x.Tenant == _tenant &&
                chainIds.Contains(x.ChainId))
            .ToListAsync(ct);

        foreach (var sessionProjection in sessionProjections)
        {
            if (sessionProjection.RevokedAt is not null)
                continue;

            var sessionDomain =
                sessionProjection.ToDomain().Revoke(at);

            sessionDomain.UpdateProjection(sessionProjection);
            sessionProjection.Version++;
        }

        foreach (var chainProjection in chainProjections)
        {
            if (chainProjection.RevokedAt is not null)
                continue;

            var chainDomain =
                chainProjection.ToDomain().Revoke(at);

            chainDomain.UpdateProjection(chainProjection);
            chainProjection.Version++;
        }

        var rootDomain = rootProjection.ToDomain().Revoke(at);

        rootDomain.UpdateProjection(rootProjection);
        rootProjection.Version++;
    }

    public async Task<IReadOnlyDictionary<SessionChainId, int>> GetSessionCountsByChainsAsync(IReadOnlyCollection<SessionChainId> chainIds, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (chainIds.Count == 0)
            return new Dictionary<SessionChainId, int>();

        var ids = chainIds.Distinct().ToArray();

        return await DbSetSession
            .AsNoTracking()
            .Where(s => s.Tenant == _tenant && ids.Contains(s.ChainId))
            .GroupBy(s => s.ChainId)
            .Select(g => new { ChainId = g.Key, Count = g.Count() })
            .ToDictionaryAsync(x => x.ChainId, x => x.Count, ct);
    }

    public async Task PurgeByUserAsync(UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_inExecution)
            throw new InvalidOperationException("Must be called inside ExecuteAsync");

        await DbSetSession
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey)
            .ExecuteDeleteAsync(ct);

        await DbSetChain
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey)
            .ExecuteDeleteAsync(ct);

        await DbSetRoot
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey)
            .ExecuteDeleteAsync(ct);

        foreach (var entry in _db.ChangeTracker
            .Entries<SessionProjection>()
            .Where(x =>
                x.Entity.Tenant == _tenant &&
                x.Entity.UserKey == userKey)
            .ToArray())
        {
            entry.State = EntityState.Detached;
        }

        foreach (var entry in _db.ChangeTracker
            .Entries<SessionChainProjection>()
            .Where(x =>
                x.Entity.Tenant == _tenant &&
                x.Entity.UserKey == userKey)
            .ToArray())
        {
            entry.State = EntityState.Detached;
        }

        foreach (var entry in _db.ChangeTracker
            .Entries<SessionRootProjection>()
            .Where(x =>
                x.Entity.Tenant == _tenant &&
                x.Entity.UserKey == userKey)
            .ToArray())
        {
            entry.State = EntityState.Detached;
        }
    }

    public async Task<bool> TryAcquireLineageFenceAsync(UserKey userKey, AuthSessionId sessionId, SessionChainId chainId, DateTimeOffset now, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_inExecution || _db.Database.CurrentTransaction is null)
        {
            throw new InvalidOperationException("Lineage fencing requires an active transaction.");
        }

        var chain = await DbSetChain
            .AsNoTracking()
            .SingleOrDefaultAsync(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.ChainId == chainId &&
                x.RevokedAt == null &&
                x.ActiveSessionId == sessionId,
                ct);

        if (chain is null)
            return false;

        var rootAcquired = await DbSetRoot
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.RootId == chain.RootId &&
                x.RevokedAt == null)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(
                    x => x.Version,
                    x => x.Version + 1),
                ct);

        if (rootAcquired != 1)
            return false;

        var chainAcquired = await DbSetChain
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.ChainId == chainId &&
                x.RootId == chain.RootId &&
                x.RevokedAt == null &&
                x.ActiveSessionId == sessionId &&
                (x.AbsoluteExpiresAt == null ||
                 x.AbsoluteExpiresAt > now))
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(x => x.Version, x => x.Version + 1),
                ct);

        if (chainAcquired != 1)
            return false;

        var sessionAcquired = await DbSetSession
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.SessionId == sessionId &&
                x.ChainId == chainId &&
                x.RevokedAt == null &&
                x.ExpiresAt > now)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(x => x.Version, x => x.Version + 1),
                ct);

        return sessionAcquired == 1;
    }
}
