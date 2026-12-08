using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.InMemory;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.Reference;

namespace CodeBeam.UltimateAuth.Users.InMemory;

public sealed class InMemoryUserIdentifierStore : InMemoryTenantSoftDeleteStore<UserIdentifier, Guid>, IUserIdentifierStore
{
    protected override Guid GetKey(UserIdentifier entity) => entity.Id;
    private readonly IUAuthPaginationPolicy _pagination;
    private readonly InMemoryAtomicContextAccessor _atomicContext;

    public InMemoryUserIdentifierStore(TenantExecutionContext tenant, InMemoryAtomicContextAccessor atomicContext, IUAuthPaginationPolicy pagination) : base(tenant, atomicContext)
    {
        _pagination = pagination;
        _atomicContext = atomicContext;
    }

    public Task<UserIdentifierExistenceResult> ExistsAsync(IdentifierExistenceQuery query, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var candidates = TenantValues()
            .Where(x =>
                x.Type == query.Type &&
                x.NormalizedValue == query.NormalizedValue);

        if (query.ExcludeIdentifierId.HasValue)
            candidates = candidates.Where(x => x.Id != query.ExcludeIdentifierId.Value);

        candidates = query.Scope switch
        {
            IdentifierExistenceScope.WithinUser =>
                candidates.Where(x => x.UserKey == query.UserKey),

            IdentifierExistenceScope.TenantPrimaryOnly =>
                candidates.Where(x => x.IsPrimary),

            IdentifierExistenceScope.TenantAny =>
                candidates,

            _ => candidates
        };

        var match = candidates.FirstOrDefault();

        if (match is null)
            return Task.FromResult(new UserIdentifierExistenceResult(false));

        return Task.FromResult(
            new UserIdentifierExistenceResult(true, match.UserKey, match.Id, match.IsPrimary));
    }

    public Task<UserIdentifier?> GetAsync(UserIdentifierType type, string normalizedValue, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var identifier = TenantValues()
            .FirstOrDefault(x =>
                x.Type == type &&
                x.NormalizedValue == normalizedValue &&
                !x.IsDeleted);

        return Task.FromResult(identifier?.Snapshot());
    }

    public Task<UserIdentifier?> GetByIdAsync(Guid id, CancellationToken ct = default)
    {
        return GetAsync(id, ct);
    }

    public Task<IReadOnlyList<UserIdentifier>> GetByUserAsync(UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var result = TenantValues()
            .Where(x => x.UserKey == userKey)
            .Where(x => !x.IsDeleted)
            .OrderBy(x => x.CreatedAt)
            .ToList()
            .AsReadOnly();

        return Task.FromResult<IReadOnlyList<UserIdentifier>>(result);
    }

    protected override void BeforeAdd(UserIdentifier entity)
    {
        base.BeforeAdd(entity);

        EnsureValueAvailable(entity);
        EnsurePrimaryAvailable(entity);
    }

    protected override void BeforeSave(UserIdentifier entity, UserIdentifier current, long expectedVersion)
    {
        base.BeforeSave(entity, current, expectedVersion);

        EnsureValueAvailable(entity);
        EnsurePrimaryAvailable(entity);
    }

    protected override void BeforeRestore(UserIdentifier entity)
    {
        base.BeforeRestore(entity);

        EnsureValueAvailable(entity);
        EnsurePrimaryAvailable(entity);
    }

    private void EnsureValueAvailable(UserIdentifier entity)
    {
        var exists = TenantValues().Any(x =>
            x.Tenant == entity.Tenant &&
            x.Type == entity.Type &&
            x.NormalizedValue == entity.NormalizedValue &&
            x.Id != entity.Id);

        if (exists)
        {
            throw new UAuthIdentifierConflictException("identifier_already_exists");
        }
    }

    private void EnsurePrimaryAvailable(UserIdentifier entity)
    {
        if (!entity.IsPrimary)
            return;

        var exists = TenantValues().Any(x =>
            x.Tenant == entity.Tenant &&
            x.UserKey == entity.UserKey &&
            x.Type == entity.Type &&
            x.Id != entity.Id &&
            x.IsPrimary &&
            !x.IsDeleted);

        if (exists)
        {
            throw new UAuthIdentifierConflictException("identifier_primary_conflict");
        }
    }

    public Task<PagedResult<UserIdentifier>> QueryAsync(UserIdentifierQuery query, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (query.UserKey is null)
            throw new UAuthIdentifierValidationException("userKey_required");

        var normalized = query.Normalize(_pagination);

        var baseQuery = TenantValues()
            .Where(x => x.UserKey == query.UserKey.Value);

        baseQuery = baseQuery.ApplySoftDeleteFilter(query.DeletionFilter, x => x.DeletedAt);

        baseQuery = query.SortBy switch
        {
            nameof(UserIdentifier.Type) => query.Descending
                ? baseQuery.OrderByDescending(x => x.Type)
                : baseQuery.OrderBy(x => x.Type),

            nameof(UserIdentifier.CreatedAt) => query.Descending
                ? baseQuery.OrderByDescending(x => x.CreatedAt)
                : baseQuery.OrderBy(x => x.CreatedAt),

            nameof(UserIdentifier.UpdatedAt) => query.Descending
                ? baseQuery.OrderByDescending(x => x.UpdatedAt)
                : baseQuery.OrderBy(x => x.UpdatedAt),

            nameof(UserIdentifier.Value) => query.Descending
                ? baseQuery.OrderByDescending(x => x.Value)
                : baseQuery.OrderBy(x => x.Value),

            nameof(UserIdentifier.NormalizedValue) => query.Descending
                ? baseQuery.OrderByDescending(x => x.NormalizedValue)
                : baseQuery.OrderBy(x => x.NormalizedValue),

            _ => baseQuery.OrderBy(x => x.CreatedAt)
        };

        var totalCount = baseQuery.Count();

        var items = baseQuery
            .Skip((normalized.PageNumber - 1) * normalized.PageSize)
            .Take(normalized.PageSize)
            .Select(x => x.Snapshot())
            .ToList()
            .AsReadOnly();

        return Task.FromResult(
            new PagedResult<UserIdentifier>(
                items,
                totalCount,
                normalized.PageNumber,
                normalized.PageSize,
                query.SortBy,
                query.Descending));

    }

    public Task<IReadOnlyList<UserIdentifier>> GetByUsersAsync(IReadOnlyList<UserKey> userKeys, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var set = userKeys.ToHashSet();

        var result = TenantValues()
            .Where(x => set.Contains(x.UserKey))
            .Where(x => !x.IsDeleted)
            .Select(x => x.Snapshot())
            .ToList()
            .AsReadOnly();

        return Task.FromResult<IReadOnlyList<UserIdentifier>>(result);
    }

    public Task SetPrimaryAsync(Guid identifierId, long expectedVersion, DateTimeOffset now, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (_atomicContext.Current is null)
        {
            throw new InvalidOperationException("primary_reassignment_requires_atomic_execution");
        }

        lock (SyncRoot)
        {
            if (!TryGet(identifierId, out var target) || target is null || target.IsDeleted)
            {
                throw new UAuthIdentifierNotFoundException("identifier_not_found");
            }

            if (target.Version != expectedVersion)
            {
                throw new UAuthConcurrencyException("identifier_concurrency_conflict");
            }

            if (target.IsPrimary)
            {
                throw new UAuthIdentifierValidationException("identifier_already_primary");
            }

            var previous = TenantValues()
                .SingleOrDefault(x =>
                    x.Tenant == target.Tenant &&
                    x.UserKey == target.UserKey &&
                    x.Type == target.Type &&
                    x.Id != target.Id &&
                    x.IsPrimary &&
                    !x.IsDeleted);

            if (previous is not null)
            {
                UpdateCore(previous.Id, previous.Version, current => current.UnsetPrimary(now));
            }

            UpdateCore(target.Id, expectedVersion, current => current.SetPrimary(now));
        }

        return Task.CompletedTask;
    }

    public Task PurgeByUserAsync(UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        RemoveTenantWhere(x => x.UserKey == userKey);

        return Task.CompletedTask;
    }
}
