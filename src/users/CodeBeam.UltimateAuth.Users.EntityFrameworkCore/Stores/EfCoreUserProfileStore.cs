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
using Microsoft.EntityFrameworkCore.Metadata.Internal;

namespace CodeBeam.UltimateAuth.Users.EntityFrameworkCore;

internal sealed class EfCoreUserProfileStore<TDbContext> : IUserProfileStore where TDbContext : DbContext
{
    private readonly TDbContext _db;
    private readonly TenantKey _tenant;
    private readonly IUAuthPaginationPolicy _pagination;

    public EfCoreUserProfileStore(TDbContext db, TenantExecutionContext tenant, IUAuthPaginationPolicy pagination)
    {
        _db = db;
        _tenant = tenant.Tenant;
        _pagination = pagination;
    }

    private DbSet<UserProfileProjection> DbSet => _db.Set<UserProfileProjection>();

    public async Task<UserProfile?> GetAsync(UserProfileKey key, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (key.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        var projection = await DbSet
            .AsNoTracking()
            .SingleOrDefaultAsync(x =>
                x.Tenant == _tenant &&
                x.UserKey == key.UserKey &&
                x.ProfileKey == key.ProfileKey.Value,
                ct);

        return projection?.ToDomain();
    }

    public async Task<bool> ExistsAsync(UserProfileKey key, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (key.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        return await DbSet
            .AnyAsync(x =>
                x.Tenant == _tenant &&
                x.UserKey == key.UserKey &&
                x.ProfileKey == key.ProfileKey.Value,
                ct);
    }

    public async Task AddAsync(UserProfile entity, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (entity.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        EfCoreLifecycleHelper.EnsureCanAdd(entity);

        var projection = entity.ToProjection();

        if (entity.Version != 0)
            throw new InvalidOperationException("New profile must have version 0.");

        var exists = await DbSet
        .AnyAsync(x =>
            x.Tenant == entity.Tenant.Value &&
            x.UserKey == entity.UserKey.Value &&
            x.ProfileKey == entity.ProfileKey.Value,
            ct);

        if (exists)
            throw new UAuthConflictException("profile_already_exists");

        DbSet.Add(projection);

        await _db.SaveChangesAsync(ct);
    }

    public async Task SaveAsync(UserProfile entity, long expectedVersion, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (entity.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        var key = new UserProfileKey(entity.Tenant, entity.UserKey, entity.ProfileKey);

        var existing = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        EfCoreLifecycleHelper.EnsureCanSave(existing.DeletedAt, entity.DeletedAt);

        entity.UpdateProjection(existing);

        existing.Version = checked(expectedVersion + 1);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task DeleteAsync(UserProfileKey key, long expectedVersion, DateTimeOffset now, CancellationToken ct = default)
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

    public async Task RestoreAsync(UserProfileKey key, long expectedVersion, DateTimeOffset now, CancellationToken ct = default)
    {
        var projection = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        if (projection.DeletedAt is null)
            return;

        var conflict = await DbSet
            .AsNoTracking()
            .AnyAsync(x =>
                x.Tenant == _tenant &&
                x.UserKey == key.UserKey &&
                x.ProfileKey == key.ProfileKey.Value &&
                x.Id != projection.Id,
                ct);

        if (conflict)
            throw new UAuthConflictException("profile_already_exists");

        var domain = projection.ToDomain();

        domain.Restore(now);

        projection.DeletedAt = domain.DeletedAt;
        projection.UpdatedAt = domain.UpdatedAt;
        projection.Version = checked(expectedVersion + 1);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task PurgeAsync(UserProfileKey key, long expectedVersion, DateTimeOffset deletedBeforeOrAt, CancellationToken ct = default)
    {
        var projection = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        EfCoreLifecycleHelper.EnsureCanPurge(projection.DeletedAt, deletedBeforeOrAt);

        DbSet.Remove(projection);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task<PagedResult<UserProfile>> QueryAsync(UserProfileQuery query, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var normalized = query.Normalize(_pagination);

        var baseQuery = DbSet
            .AsNoTracking()
            .Where(x => x.Tenant == _tenant);

        if (query.UserKey is { } userKey)
        {
            baseQuery = baseQuery.Where(x => x.UserKey == userKey);
        }

        if (query.ProfileKey != null)
        {
            baseQuery = baseQuery.Where(x => x.ProfileKey == query.ProfileKey.Value);
        }

        baseQuery = baseQuery.ApplySoftDeleteFilter(query.DeletionFilter, x => x.DeletedAt);

        baseQuery = query.SortBy switch
        {
            nameof(UserProfile.CreatedAt) =>
                query.Descending
                    ? baseQuery.OrderByDescending(x => x.CreatedAt)
                    : baseQuery.OrderBy(x => x.CreatedAt),

            nameof(UserProfile.DisplayName) =>
                query.Descending
                    ? baseQuery.OrderByDescending(x => x.DisplayName)
                    : baseQuery.OrderBy(x => x.DisplayName),

            nameof(UserProfile.FirstName) =>
                query.Descending
                    ? baseQuery.OrderByDescending(x => x.FirstName)
                    : baseQuery.OrderBy(x => x.FirstName),

            nameof(UserProfile.LastName) =>
                query.Descending
                    ? baseQuery.OrderByDescending(x => x.LastName)
                    : baseQuery.OrderBy(x => x.LastName),

            _ => baseQuery.OrderBy(x => x.CreatedAt)
        };

        var total = await baseQuery.CountAsync(ct);

        var items = await baseQuery
            .Skip((normalized.PageNumber - 1) * normalized.PageSize)
            .Take(normalized.PageSize)
            .ToListAsync(ct);

        return new PagedResult<UserProfile>(
            items.Select(x => x.ToDomain()).ToList(),
            total,
            normalized.PageNumber,
            normalized.PageSize,
            query.SortBy,
            query.Descending);
    }

    public async Task<IReadOnlyList<UserProfile>> GetByUsersAsync(IReadOnlyList<UserKey> userKeys, ProfileKey profileKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var projections = await DbSet
            .AsNoTracking()
            .Where(x => x.Tenant == _tenant)
            .Where(x => userKeys.Contains(x.UserKey))
            .Where(x => x.ProfileKey == profileKey.Value)
            .Where(x => x.DeletedAt == null)
            .ToListAsync(ct);

        return projections.Select(x => x.ToDomain()).ToList();
    }

    public async Task<IReadOnlyList<UserProfile>> GetAllProfilesByUserAsync(UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var projections = await DbSet
            .AsNoTracking()
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.DeletedAt == null)
            .ToListAsync(ct);

        return projections
            .Select(x => x.ToDomain())
            .ToList();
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

    private async Task<UserProfileProjection> GetRequiredProjectionAsync(UserProfileKey key, long expectedVersion, CancellationToken ct)
    {
        if (key.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        var projection = await DbSet
            .SingleOrDefaultAsync(x =>
                x.Tenant == _tenant &&
                x.UserKey == key.UserKey &&
                x.ProfileKey == key.ProfileKey.Value,
                ct);

        if (projection is null)
            throw new UAuthNotFoundException("user_profile_not_found");

        EfCoreLifecycleHelper.EnsureVersion(projection.Version, expectedVersion);

        return projection;
    }
}
