using CodeBeam.UltimateAuth.Authorization.Contracts;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace CodeBeam.UltimateAuth.Authorization.EntityFrameworkCore;

internal sealed class EfCoreRoleStore<TDbContext> : IRoleStore where TDbContext : DbContext
{
    private readonly TDbContext _db;
    private readonly TenantKey _tenant;
    private readonly IUAuthPaginationPolicy _pagination;

    public EfCoreRoleStore(TDbContext db, TenantExecutionContext tenant, IUAuthPaginationPolicy pagination)
    {
        _db = db;
        _tenant = tenant.Tenant;
        _pagination = pagination;
    }

    private DbSet<RoleProjection> DbSetRole => _db.Set<RoleProjection>();
    private DbSet<RolePermissionProjection> DbSetPermission => _db.Set<RolePermissionProjection>();

    public async Task<bool> ExistsAsync(RoleKey key, CancellationToken ct = default)
    {
        if (key.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        return await DbSetRole
            .AnyAsync(x =>
                x.Tenant == _tenant &&
                x.Id == key.RoleId,
                ct);
    }

    public async Task AddAsync(Role role, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (role.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        if (role.Version != 0)
            throw new InvalidOperationException("New role must have version 0.");

        EfCoreLifecycleHelper.EnsureCanAdd(role);

        await EnsureNameAvailableAsync(role.Id, role.NormalizedName, ct);

        var entity = RoleMapper.ToProjection(role);

        DbSetRole.Add(entity);

        var permissionEntities = role.Permissions.Select(p => RolePermissionMapper.ToProjection(_tenant, role.Id, p));

        DbSetPermission.AddRange(permissionEntities);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task<Role?> GetAsync(RoleKey key, CancellationToken ct = default)
    {
        if (key.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        var entity = await DbSetRole
            .AsNoTracking()
            .SingleOrDefaultAsync(x =>
                x.Tenant == _tenant &&
                x.Id == key.RoleId,
                ct);

        if (entity is null)
            return null;

        var permissions = await DbSetPermission
            .AsNoTracking()
            .Where(x =>
                x.Tenant == _tenant &&
                x.RoleId == key.RoleId)
            .ToListAsync(ct);

        return RoleMapper.ToDomain(entity, permissions);
    }

    public async Task SaveAsync(Role role, long expectedVersion, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (role.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        var key = new RoleKey(role.Tenant, role.Id);

        var entity = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        EfCoreLifecycleHelper.EnsureCanSave(entity.DeletedAt, role.DeletedAt);

        if (entity.NormalizedName != role.NormalizedName)
        {
            await EnsureNameAvailableAsync(role.Id, role.NormalizedName, ct);
        }

        var existingPermissions = await DbSetPermission
            .Where(x =>
                x.Tenant == _tenant &&
                x.RoleId == role.Id)
            .ToListAsync(ct);

        RoleMapper.UpdateProjection(role, entity);

        entity.Version = checked(expectedVersion + 1);

        DbSetPermission.RemoveRange(existingPermissions);

        var newPermissions = role.Permissions.Select(p => RolePermissionMapper.ToProjection(_tenant, role.Id, p));

        DbSetPermission.AddRange(newPermissions);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task DeleteAsync(RoleKey key, long expectedVersion, DateTimeOffset now, CancellationToken ct = default)
    {
        var entity = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        if (entity.DeletedAt is not null)
            return;

        entity.DeletedAt = now;
        entity.UpdatedAt = now;
        entity.Version = checked(expectedVersion + 1);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task RestoreAsync(RoleKey key, long expectedVersion, DateTimeOffset now, CancellationToken ct = default)
    {
        var entity = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        if (entity.DeletedAt is null)
            return;

        await EnsureNameAvailableAsync(entity.Id, entity.NormalizedName, ct);

        entity.DeletedAt = null;
        entity.UpdatedAt = now;
        entity.Version = checked(expectedVersion + 1);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task PurgeAsync(RoleKey key, long expectedVersion, DateTimeOffset deletedBeforeOrAt, CancellationToken ct = default)
    {
        var entity = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        EfCoreLifecycleHelper.EnsureCanPurge(entity.DeletedAt, deletedBeforeOrAt);

        var permissions = await DbSetPermission
            .Where(x =>
                x.Tenant == _tenant &&
                x.RoleId == key.RoleId)
            .ToListAsync(ct);

        DbSetPermission.RemoveRange(permissions);
        DbSetRole.Remove(entity);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public Task<Role?> GetByNameAsync(string normalizedName, CancellationToken ct = default)
    {
        return GetByNameAsync(normalizedName, includeDeleted: false, ct: ct);
    }

    public async Task<Role?> GetByNameAsync(string normalizedName, bool includeDeleted, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var entity = await DbSetRole
            .AsNoTracking()
            .SingleOrDefaultAsync(x =>
                x.Tenant == _tenant &&
                x.NormalizedName == normalizedName &&
                (includeDeleted || x.DeletedAt == null),
                ct);

        if (entity is null)
            return null;

        var permissions = await DbSetPermission
            .AsNoTracking()
            .Where(x =>
                x.Tenant == _tenant &&
                x.RoleId == entity.Id)
            .ToListAsync(ct);

        return RoleMapper.ToDomain(entity, permissions);
    }

    public async Task<IReadOnlyCollection<Role>> GetByIdsAsync(IReadOnlyCollection<RoleId> roleIds, CancellationToken ct = default)
    {
        var entities = await DbSetRole
            .AsNoTracking()
            .Where(x =>
                x.Tenant == _tenant &&
                roleIds.Contains(x.Id) &&
                x.DeletedAt == null)
            .ToListAsync(ct);

        var roleIdsSet = entities.Select(x => x.Id).ToList();

        var permissions = await DbSetPermission
            .AsNoTracking()
            .Where(x =>
                x.Tenant == _tenant &&
                roleIdsSet.Contains(x.RoleId))
            .ToListAsync(ct);

        var permissionLookup = permissions
            .GroupBy(x => x.RoleId)
            .ToDictionary(x => x.Key);

        var result = new List<Role>(entities.Count);

        foreach (var entity in entities)
        {
            permissionLookup.TryGetValue(entity.Id, out var perms);

            result.Add(RoleMapper.ToDomain(entity, perms ?? Enumerable.Empty<RolePermissionProjection>()));
        }

        return result.AsReadOnly();
    }


    // TODO: Add UltimateAuth standard: tiebreaker for sorting fields that are not unique.
    public async Task<PagedResult<Role>> QueryAsync(RoleQuery query, CancellationToken ct = default)
    {
        var normalized = query.Normalize(_pagination);

        var baseQuery = DbSetRole
            .AsNoTracking()
            .Where(x => x.Tenant == _tenant);

        baseQuery = baseQuery.ApplySoftDeleteFilter(query.DeletionFilter, x => x.DeletedAt);

        if (!string.IsNullOrWhiteSpace(query.Search))
        {
            var search = query.Search.Trim().ToUpperInvariant();
            baseQuery = baseQuery.Where(x => x.NormalizedName.Contains(search));
        }

        baseQuery = query.SortBy switch
        {
            nameof(Role.CreatedAt) =>
                query.Descending ? baseQuery.OrderByDescending(x => x.CreatedAt) : baseQuery.OrderBy(x => x.CreatedAt),

            nameof(Role.UpdatedAt) =>
                query.Descending ? baseQuery.OrderByDescending(x => x.UpdatedAt) : baseQuery.OrderBy(x => x.UpdatedAt),

            nameof(Role.Name) =>
                query.Descending ? baseQuery.OrderByDescending(x => x.Name) : baseQuery.OrderBy(x => x.Name),

            nameof(Role.NormalizedName) =>
                query.Descending ? baseQuery.OrderByDescending(x => x.NormalizedName) : baseQuery.OrderBy(x => x.NormalizedName),

            _ => baseQuery.OrderBy(x => x.CreatedAt)
        };

        var total = await baseQuery.CountAsync(ct);

        var items = await baseQuery
            .Skip((normalized.PageNumber - 1) * normalized.PageSize)
            .Take(normalized.PageSize)
            .ToListAsync(ct);

        var roleIds = items.Select(x => x.Id).ToList();

        var permissions = await DbSetPermission
            .AsNoTracking()
            .Where(x =>
                x.Tenant == _tenant &&
                roleIds.Contains(x.RoleId))
            .ToListAsync(ct);

        var lookup = permissions
            .GroupBy(x => x.RoleId)
            .ToDictionary(x => x.Key);

        var result = items
            .Select(x =>
            {
                lookup.TryGetValue(x.Id, out var perms);
                return RoleMapper.ToDomain(x, perms ?? Enumerable.Empty<RolePermissionProjection>());
            })
            .ToList()
            .AsReadOnly();

        return new PagedResult<Role>(
            result,
            total,
            normalized.PageNumber,
            normalized.PageSize,
            query.SortBy,
            query.Descending);
    }

    private async Task<RoleProjection> GetRequiredProjectionAsync(RoleKey key, long expectedVersion, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        if (key.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        var entity = await DbSetRole
            .SingleOrDefaultAsync(x =>
                x.Tenant == _tenant &&
                x.Id == key.RoleId,
                ct);

        if (entity is null)
            throw new UAuthNotFoundException("role_not_found");

        EfCoreLifecycleHelper.EnsureVersion(entity.Version, expectedVersion);

        return entity;
    }

    private async Task EnsureNameAvailableAsync(RoleId roleId, string normalizedName, CancellationToken ct)
    {
        var exists = await DbSetRole
            .AsNoTracking()
            .AnyAsync(x =>
                x.Tenant == _tenant &&
                x.NormalizedName == normalizedName &&
                x.Id != roleId,
                ct);

        if (exists)
            throw new UAuthConflictException("role_name_already_exists");
    }
}
