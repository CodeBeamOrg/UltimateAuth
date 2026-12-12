using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.EntityFrameworkCore;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.Reference;
using Microsoft.EntityFrameworkCore;

namespace CodeBeam.UltimateAuth.Users.EntityFrameworkCore;

internal sealed class EfCoreUserLifecycleStore<TDbContext> : IUserLifecycleStore where TDbContext : DbContext
{
    private readonly TDbContext _db;
    private readonly TenantKey _tenant;
    private readonly IUAuthPaginationPolicy _pagination;

    public EfCoreUserLifecycleStore(TDbContext db, TenantExecutionContext tenant, IUAuthPaginationPolicy pagination)
    {
        _db = db;
        _tenant = tenant.Tenant;
        _pagination = pagination;
    }

    private DbSet<UserLifecycleProjection> DbSet => _db.Set<UserLifecycleProjection>();

    public async Task<UserLifecycle?> GetAsync(UserLifecycleKey key, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (key.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        var projection = await DbSet
            .AsNoTracking()
            .SingleOrDefaultAsync(
                x => x.Tenant == _tenant &&
                     x.UserKey == key.UserKey,
                ct);

        return projection?.ToDomain();
    }

    public async Task<bool> ExistsAsync(UserLifecycleKey key, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (key.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        return await DbSet
            .AnyAsync(
                x => x.Tenant == _tenant &&
                     x.UserKey == key.UserKey,
                ct);
    }

    public async Task AddAsync(UserLifecycle entity, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (entity.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        EfCoreLifecycleHelper.EnsureCanAdd(entity);

        if (entity.Version != 0)
            throw new InvalidOperationException("New lifecycle must have version 0.");

        var exists = await DbSet
            .AsNoTracking()
            .AnyAsync(
                x =>
                    x.Tenant == _tenant &&
                    x.UserKey == entity.UserKey,
                ct);

        if (exists)
            throw new UAuthConflictException("user_lifecycle_exists");

        var projection = entity.ToProjection();

        DbSet.Add(projection);

        await _db.SaveChangesAsync(ct);
    }

    public async Task SaveAsync(UserLifecycle entity, long expectedVersion, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (entity.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        var existing = await DbSet
            .SingleOrDefaultAsync(x =>
                x.Tenant == _tenant &&
                x.UserKey == entity.UserKey,
                ct);

        if (existing is null)
            throw new UAuthNotFoundException("user_lifecycle_not_found");

        EfCoreLifecycleHelper.EnsureVersion(existing.Version, expectedVersion);
        EfCoreLifecycleHelper.EnsureCanSave(existing.DeletedAt, entity.DeletedAt);

        if (entity.SecurityVersion < existing.SecurityVersion)
            throw new UAuthConflictException("security_version_regression");

        entity.UpdateProjection(existing);
        existing.Version = checked(expectedVersion + 1);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task DeleteAsync(UserLifecycleKey key, long expectedVersion, DateTimeOffset now, CancellationToken ct = default)
    {
        var projection = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        if (projection.DeletedAt is not null)
            return;

        var domain = projection.ToDomain();

        domain.MarkDeleted(now);

        projection.DeletedAt = domain.DeletedAt;
        projection.UpdatedAt = domain.UpdatedAt;
        projection.SecurityVersion = domain.SecurityVersion;
        projection.Version = checked(expectedVersion + 1);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task RestoreAsync(UserLifecycleKey key, long expectedVersion, DateTimeOffset now, CancellationToken ct = default)
    {
        var projection = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        if (projection.DeletedAt is null)
            return;

        var domain = projection.ToDomain();

        domain.Restore(now);

        projection.DeletedAt = domain.DeletedAt;
        projection.UpdatedAt = domain.UpdatedAt;
        projection.Version = checked(expectedVersion + 1);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task PurgeAsync(UserLifecycleKey key, long expectedVersion, DateTimeOffset deletedBeforeOrAt, CancellationToken ct = default)
    {
        var projection = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        EfCoreLifecycleHelper.EnsureCanPurge(projection.DeletedAt, deletedBeforeOrAt);

        DbSet.Remove(projection);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task<PagedResult<UserLifecycle>> QueryAsync(UserLifecycleQuery query, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var normalized = query.Normalize(_pagination);

        var baseQuery = DbSet
            .AsNoTracking()
            .Where(x => x.Tenant == _tenant);

        baseQuery = baseQuery.ApplySoftDeleteFilter(query.DeletionFilter, x => x.DeletedAt);

        if (query.Status != null)
            baseQuery = baseQuery.Where(x => x.Status == query.Status);

        baseQuery = query.SortBy switch
        {
            nameof(UserLifecycle.Id) =>
                query.Descending ? baseQuery.OrderByDescending(x => x.Id) : baseQuery.OrderBy(x => x.Id),

            nameof(UserLifecycle.UserKey) =>
                query.Descending ? baseQuery.OrderByDescending(x => x.UserKey) : baseQuery.OrderBy(x => x.UserKey),

            nameof(UserLifecycle.CreatedAt) =>
                query.Descending ? baseQuery.OrderByDescending(x => x.CreatedAt) : baseQuery.OrderBy(x => x.CreatedAt),

            nameof(UserLifecycle.UpdatedAt) =>
                query.Descending ? baseQuery.OrderByDescending(x => x.UpdatedAt) : baseQuery.OrderBy(x => x.UpdatedAt),

            nameof(UserLifecycle.DeletedAt) =>
                query.Descending ? baseQuery.OrderByDescending(x => x.DeletedAt) : baseQuery.OrderBy(x => x.DeletedAt),

            nameof(UserLifecycle.Status) =>
                query.Descending ? baseQuery.OrderByDescending(x => x.Status) : baseQuery.OrderBy(x => x.Status),

            _ => baseQuery.OrderBy(x => x.CreatedAt)
        };

        var total = await baseQuery.CountAsync(ct);

        var items = await baseQuery
            .Skip((normalized.PageNumber - 1) * normalized.PageSize)
            .Take(normalized.PageSize)
            .ToListAsync(ct);

        return new PagedResult<UserLifecycle>(
            items.Select(x => x.ToDomain()).ToList(),
            total,
            normalized.PageNumber,
            normalized.PageSize,
            query.SortBy,
            query.Descending);
    }

    public async Task<bool> TryAcquireAuthenticationFenceAsync(UserLifecycleKey key, long expectedSecurityVersion, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (key.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        if (!_db.Database.IsRelational())
        {
            throw new NotSupportedException("Authentication fencing requires a relational database.");
        }

        if (_db.Database.CurrentTransaction is null)
        {
            throw new InvalidOperationException("Authentication fence requires an active transaction.");
        }

        var affected = await DbSet
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == key.UserKey &&
                x.DeletedAt == null &&
                x.SecurityVersion == expectedSecurityVersion &&
                (
                    x.Status == UserStatus.Active ||
                    x.Status == UserStatus.SelfSuspended ||
                    x.Status == UserStatus.Suspended
                ))
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(
                    x => x.Version,
                    x => x.Version),
                ct);

        return affected == 1;
    }

    private async Task<UserLifecycleProjection> GetRequiredProjectionAsync(UserLifecycleKey key, long expectedVersion, CancellationToken ct)
    {
        if (key.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        var projection = await DbSet
            .SingleOrDefaultAsync(x =>
                x.Tenant == _tenant &&
                x.UserKey == key.UserKey,
                ct);

        if (projection is null)
            throw new UAuthNotFoundException("user_lifecycle_not_found");

        EfCoreLifecycleHelper.EnsureVersion(projection.Version, expectedVersion);

        return projection;
    }
}
