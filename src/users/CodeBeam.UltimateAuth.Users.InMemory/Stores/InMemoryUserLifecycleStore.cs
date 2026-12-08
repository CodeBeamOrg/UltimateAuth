using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.InMemory;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.Reference;

namespace CodeBeam.UltimateAuth.Users.InMemory;

public sealed class InMemoryUserLifecycleStore : InMemoryTenantSoftDeleteStore<UserLifecycle, UserLifecycleKey>, IUserLifecycleStore
{
    protected override UserLifecycleKey GetKey(UserLifecycle entity)
        => new(entity.Tenant, entity.UserKey);

    protected override void ValidateKeyAccess(UserLifecycleKey key)
    {
        ValidateTenantAccess(key.Tenant);
    }

    private readonly IUAuthPaginationPolicy _pagination;
    private readonly InMemoryAtomicContextAccessor _atomicContext;

    public InMemoryUserLifecycleStore(TenantExecutionContext tenant, InMemoryAtomicContextAccessor atomicContext, IUAuthPaginationPolicy pagination) : base(tenant, atomicContext)
    {
        _pagination = pagination;
        _atomicContext = atomicContext;
    }

    public Task<PagedResult<UserLifecycle>> QueryAsync(UserLifecycleQuery query, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var normalized = query.Normalize(_pagination);
        var baseQuery = TenantValues().AsQueryable();

        baseQuery = baseQuery.ApplySoftDeleteFilter(query.DeletionFilter, x => x.DeletedAt);

        if (query.Status != null)
            baseQuery = baseQuery.Where(x => x.Status == query.Status);

        baseQuery = query.SortBy switch
        {
            nameof(UserLifecycle.Id) =>
                query.Descending
                    ? baseQuery.OrderByDescending(x => x.Id)
                    : baseQuery.OrderBy(x => x.Id),

            nameof(UserLifecycle.CreatedAt) =>
                query.Descending
                    ? baseQuery.OrderByDescending(x => x.CreatedAt)
                    : baseQuery.OrderBy(x => x.CreatedAt),

            nameof(UserLifecycle.Status) =>
                query.Descending
                    ? baseQuery.OrderByDescending(x => x.Status)
                    : baseQuery.OrderBy(x => x.Status),

            nameof(UserLifecycle.UserKey) =>
                query.Descending
                    ? baseQuery.OrderByDescending(x => x.UserKey.Value)
                    : baseQuery.OrderBy(x => x.UserKey.Value),

            nameof(UserLifecycle.DeletedAt) =>
                query.Descending
                    ? baseQuery.OrderByDescending(x => x.DeletedAt)
                    : baseQuery.OrderBy(x => x.DeletedAt),

            _ => baseQuery.OrderBy(x => x.CreatedAt)
        };

        var totalCount = baseQuery.Count();
        var items = baseQuery.Skip((normalized.PageNumber - 1) * normalized.PageSize).Take(normalized.PageSize).Select(x => x.Snapshot()).ToList().AsReadOnly();

        return Task.FromResult(new PagedResult<UserLifecycle>(items, totalCount, normalized.PageNumber, normalized.PageSize, query.SortBy, query.Descending));
    }

    public async Task<bool> TryAcquireAuthenticationFenceAsync(UserLifecycleKey key, long expectedSecurityVersion, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (_atomicContext.Current is null)
        {
            throw new InvalidOperationException("Authentication fence requires an active atomic operation.");
        }

        var lifecycle = await GetAsync(key, ct);

        if (lifecycle is null || lifecycle.IsDeleted)
            return false;

        if (lifecycle.SecurityVersion != expectedSecurityVersion)
            return false;

        return lifecycle.Status is
            UserStatus.Active or
            UserStatus.SelfSuspended or
            UserStatus.Suspended;
    }
}
