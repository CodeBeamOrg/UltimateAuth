using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.EntityFrameworkCore;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.Reference;
using Microsoft.EntityFrameworkCore;

namespace CodeBeam.UltimateAuth.Users.EntityFrameworkCore;

internal sealed class EfCoreUserIdentifierStore<TDbContext> : IUserIdentifierStore where TDbContext : DbContext
{
    private readonly TDbContext _db;
    private readonly TenantKey _tenant;
    private readonly IUAuthPaginationPolicy _pagination;

    public EfCoreUserIdentifierStore(TDbContext db, TenantExecutionContext tenant, IUAuthPaginationPolicy pagination)
    {
        _db = db;
        _tenant = tenant.Tenant;
        _pagination = pagination;
    }

    private DbSet<UserIdentifierProjection> DbSet => _db.Set<UserIdentifierProjection>();

    public async Task<bool> ExistsAsync(Guid key, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        return await DbSet
            .AnyAsync(x =>
                x.Id == key &&
                x.Tenant == _tenant,
                ct);
    }

    public async Task<UserIdentifierExistenceResult> ExistsAsync(IdentifierExistenceQuery query, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var q = DbSet
            .AsNoTracking()
            .Where(x =>
                x.Tenant == _tenant &&
                x.Type == query.Type &&
                x.NormalizedValue == query.NormalizedValue);

        if (query.ExcludeIdentifierId.HasValue)
            q = q.Where(x => x.Id != query.ExcludeIdentifierId.Value);

        q = query.Scope switch
        {
            IdentifierExistenceScope.WithinUser =>
                q.Where(x => x.UserKey == query.UserKey),

            IdentifierExistenceScope.TenantPrimaryOnly =>
                q.Where(x => x.IsPrimary),

            IdentifierExistenceScope.TenantAny =>
                q,

            _ => q
        };

        var match = await q
            .Select(x => new
            {
                x.Id,
                x.UserKey,
                x.IsPrimary
            })
            .FirstOrDefaultAsync(ct);

        if (match is null)
            return new UserIdentifierExistenceResult(false);

        return new UserIdentifierExistenceResult(
            true,
            match.UserKey,
            match.Id,
            match.IsPrimary);
    }

    public async Task<UserIdentifier?> GetAsync(Guid key, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var projection = await DbSet
            .AsNoTracking()
            .SingleOrDefaultAsync(x =>
                x.Id == key &&
                x.Tenant == _tenant,
                ct);

        return projection?.ToDomain();
    }

    public async Task<UserIdentifier?> GetAsync(UserIdentifierType type, string normalizedValue, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var projection = await DbSet
            .AsNoTracking()
            .SingleOrDefaultAsync(
                x =>
                    x.Tenant == _tenant &&
                    x.Type == type &&
                    x.NormalizedValue == normalizedValue &&
                    x.DeletedAt == null,
                ct);

        return projection?.ToDomain();
    }

    public async Task<UserIdentifier?> GetByIdAsync(Guid id, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var projection = await DbSet
            .AsNoTracking()
            .SingleOrDefaultAsync(x =>
                x.Id == id &&
                x.Tenant == _tenant,
                ct);

        return projection?.ToDomain();
    }

    public async Task<IReadOnlyList<UserIdentifier>> GetByUserAsync(UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var projections = await DbSet
            .AsNoTracking()
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.DeletedAt == null)
            .OrderBy(x => x.CreatedAt)
            .ToListAsync(ct);

        return projections.Select(x => x.ToDomain()).ToList();
    }

    public async Task AddAsync(UserIdentifier entity, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (entity.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        if (entity.Version != 0)
            throw new UAuthValidationException("New identifier must have version 0.");

        EfCoreLifecycleHelper.EnsureCanAdd(entity);

        await EnsureValueAvailableAsync(entity, ct);
        await EnsurePrimaryAvailableAsync(entity, ct);

        DbSet.Add(entity.ToProjection());

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task SaveAsync(UserIdentifier entity, long expectedVersion, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (entity.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        var existing = await GetRequiredProjectionAsync(entity.Id, expectedVersion, ct);

        EfCoreLifecycleHelper.EnsureCanSave(existing.DeletedAt, entity.DeletedAt);

        await EnsureValueAvailableAsync(entity, ct);
        await EnsurePrimaryAvailableAsync(entity, ct);

        entity.UpdateProjection(existing);

        existing.Version = checked(expectedVersion + 1);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task DeleteAsync(Guid key, long expectedVersion, DateTimeOffset now, CancellationToken ct = default)
    {
        var projection = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        if (projection.DeletedAt is not null)
            return;

        var domain = projection.ToDomain();

        domain.MarkDeleted(now);

        projection.DeletedAt = domain.DeletedAt;
        projection.UpdatedAt = domain.UpdatedAt;
        projection.Version = checked(expectedVersion + 1);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task RestoreAsync(Guid key, long expectedVersion, DateTimeOffset now, CancellationToken ct = default)
    {
        var projection = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        if (projection.DeletedAt is null)
            return;

        var domain = projection.ToDomain();

        await EnsureValueAvailableAsync(domain, ct);
        await EnsurePrimaryAvailableAsync(domain, ct);

        domain.Restore(now);

        projection.DeletedAt = domain.DeletedAt;
        projection.UpdatedAt = domain.UpdatedAt;
        projection.Version = checked(expectedVersion + 1);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task PurgeAsync(Guid key, long expectedVersion, DateTimeOffset deletedBeforeOrAt, CancellationToken ct = default)
    {
        var projection = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        EfCoreLifecycleHelper.EnsureCanPurge(projection.DeletedAt, deletedBeforeOrAt);

        DbSet.Remove(projection);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task<IReadOnlyList<UserIdentifier>> GetByUsersAsync(IReadOnlyList<UserKey> userKeys, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (userKeys is null || userKeys.Count == 0)
            return Array.Empty<UserIdentifier>();

        var projections = await DbSet
            .AsNoTracking()
            .Where(x =>
                x.Tenant == _tenant &&
                userKeys.Contains(x.UserKey) &&
                x.DeletedAt == null)
            .OrderBy(x => x.UserKey)
            .ThenBy(x => x.CreatedAt)
            .ToListAsync(ct);

        return projections
            .Select(x => x.ToDomain())
            .ToList();
    }

    public async Task<PagedResult<UserIdentifier>> QueryAsync(UserIdentifierQuery query, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (query.UserKey is null)
            throw new UAuthIdentifierValidationException("userKey_required");

        var normalized = query.Normalize(_pagination);

        var baseQuery = DbSet
            .AsNoTracking()
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == query.UserKey);

        baseQuery = baseQuery.ApplySoftDeleteFilter(query.DeletionFilter, x => x.DeletedAt);

        baseQuery = query.SortBy switch
        {
            nameof(UserIdentifier.Type) =>
                query.Descending
                    ? baseQuery.OrderByDescending(x => x.Type)
                    : baseQuery.OrderBy(x => x.Type),

            nameof(UserIdentifier.CreatedAt) =>
                query.Descending
                    ? baseQuery.OrderByDescending(x => x.CreatedAt)
                    : baseQuery.OrderBy(x => x.CreatedAt),

            nameof(UserIdentifier.UpdatedAt) =>
                query.Descending
                    ? baseQuery.OrderByDescending(x => x.UpdatedAt)
                    : baseQuery.OrderBy(x => x.UpdatedAt),

            nameof(UserIdentifier.DeletedAt) =>
                query.Descending
                    ? baseQuery.OrderByDescending(x => x.DeletedAt)
                    : baseQuery.OrderBy(x => x.DeletedAt),

            nameof(UserIdentifier.Value) =>
                query.Descending
                    ? baseQuery.OrderByDescending(x => x.Value)
                    : baseQuery.OrderBy(x => x.Value),

            nameof(UserIdentifier.NormalizedValue) =>
                query.Descending
                    ? baseQuery.OrderByDescending(x => x.NormalizedValue)
                    : baseQuery.OrderBy(x => x.NormalizedValue),

            _ => baseQuery.OrderBy(x => x.CreatedAt)
        };

        var total = await baseQuery.CountAsync(ct);

        var items = await baseQuery
            .Skip((normalized.PageNumber - 1) * normalized.PageSize)
            .Take(normalized.PageSize)
            .ToListAsync(ct);

        return new PagedResult<UserIdentifier>(
            items.Select(x => x.ToDomain()).ToList(),
            total,
            normalized.PageNumber,
            normalized.PageSize,
            query.SortBy,
            query.Descending);
    }

    private async Task<UserIdentifierProjection> GetRequiredProjectionAsync(Guid key, long expectedVersion, CancellationToken ct)
    {
        var projection = await DbSet
            .SingleOrDefaultAsync(x =>
                x.Id == key &&
                x.Tenant == _tenant,
                ct);

        if (projection is null)
            throw new UAuthNotFoundException("identifier_not_found");

        EfCoreLifecycleHelper.EnsureVersion(projection.Version, expectedVersion);

        return projection;
    }

    private async Task EnsureValueAvailableAsync(UserIdentifier entity, CancellationToken ct)
    {
        var exists = await DbSet
            .AsNoTracking()
            .AnyAsync(x =>
                x.Tenant == _tenant &&
                x.Type == entity.Type &&
                x.NormalizedValue == entity.NormalizedValue &&
                x.Id != entity.Id,
                ct);

        if (exists)
            throw new UAuthIdentifierConflictException("identifier_already_exists");
    }

    private async Task EnsurePrimaryAvailableAsync(UserIdentifier entity, CancellationToken ct)
    {
        if (!entity.IsPrimary)
            return;

        var exists = await DbSet
            .AsNoTracking()
            .AnyAsync(x =>
                x.Tenant == _tenant &&
                x.UserKey == entity.UserKey &&
                x.Type == entity.Type &&
                x.Id != entity.Id &&
                x.IsPrimary &&
                x.DeletedAt == null,
                ct);

        if (exists)
            throw new UAuthIdentifierConflictException("identifier_primary_conflict");
    }

    public async Task SetPrimaryAsync(
        Guid identifierId,
        long expectedVersion,
        DateTimeOffset now,
        CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (_db.Database.CurrentTransaction is not null)
        {
            await SetPrimaryCoreAsync(identifierId, expectedVersion, now, ct);
            return;
        }

        var strategy = _db.Database.CreateExecutionStrategy();

        await strategy.ExecuteAsync(async executionCt =>
        {
            await using var transaction = await _db.Database.BeginTransactionAsync(executionCt);

            await SetPrimaryCoreAsync(identifierId, expectedVersion, now, executionCt);
            await transaction.CommitAsync(executionCt);
        }, ct);
    }

    private async Task SetPrimaryCoreAsync(
        Guid identifierId,
        long expectedVersion,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var target = await DbSet
            .AsNoTracking()
            .SingleOrDefaultAsync(x =>
                x.Tenant == _tenant &&
                x.Id == identifierId,
                ct);

        if (target is null || target.DeletedAt is not null)
        {
            throw new UAuthIdentifierNotFoundException(
                "identifier_not_found");
        }

        if (target.Version != expectedVersion)
        {
            throw new UAuthConcurrencyException(
                "identifier_concurrency_conflict");
        }

        if (target.IsPrimary)
        {
            throw new UAuthIdentifierValidationException(
                "identifier_already_primary");
        }

        var previous = await DbSet
            .AsNoTracking()
            .SingleOrDefaultAsync(x =>
                x.Tenant == _tenant &&
                x.UserKey == target.UserKey &&
                x.Type == target.Type &&
                x.Id != target.Id &&
                x.IsPrimary &&
                x.DeletedAt == null,
                ct);

        if (previous is not null)
        {
            var cleared = await DbSet
                .Where(x =>
                    x.Tenant == _tenant &&
                    x.Id == previous.Id &&
                    x.Version == previous.Version &&
                    x.IsPrimary &&
                    x.DeletedAt == null)
                .ExecuteUpdateAsync(
                    updates => updates
                        .SetProperty(x => x.IsPrimary, false)
                        .SetProperty(x => x.UpdatedAt, now)
                        .SetProperty(x => x.Version, x => x.Version + 1),
                    ct);

            if (cleared != 1)
            {
                throw new UAuthConcurrencyException(
                    "identifier_primary_concurrency_conflict");
            }
        }

        var assigned = await DbSet
            .Where(x =>
                x.Tenant == _tenant &&
                x.Id == identifierId &&
                x.Version == expectedVersion &&
                !x.IsPrimary &&
                x.DeletedAt == null)
            .ExecuteUpdateAsync(
                updates => updates
                    .SetProperty(x => x.IsPrimary, true)
                    .SetProperty(x => x.UpdatedAt, now)
                    .SetProperty(x => x.Version, x => x.Version + 1),
                ct);

        if (assigned != 1)
        {
            throw new UAuthConcurrencyException(
                "identifier_primary_concurrency_conflict");
        }
    }

    public async Task PurgeByUserAsync(UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var entities = await DbSet
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey)
            .ToListAsync(ct);

        DbSet.RemoveRange(entities);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }
}
