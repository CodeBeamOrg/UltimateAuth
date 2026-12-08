using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.InMemory;

public abstract class InMemoryTenantVersionedStore<TEntity, TKey> : InMemoryVersionedStore<TEntity, TKey>
    where TEntity : class, IVersionedEntity, IEntitySnapshot<TEntity>, ITenantEntity
    where TKey : notnull, IEquatable<TKey>
{
    private readonly TenantExecutionContext _tenant;

    protected InMemoryTenantVersionedStore(TenantExecutionContext tenant, InMemoryAtomicContextAccessor atomicContext)
        : base(atomicContext)
    {
        _tenant = tenant;
    }

    protected void ValidateTenantAccess(TenantKey tenant)
    {
        if (!_tenant.IsGlobal && tenant != _tenant.Tenant)
        {
            throw new UAuthConflictException("tenant_mismatch");
        }
    }

    protected override void ValidateAccess(TEntity entity)
    {
        ValidateTenantAccess(entity.Tenant);
        base.ValidateAccess(entity);
    }

    protected IReadOnlyList<TEntity> TenantValues()
    {
        return Values().Where(x => x.Tenant == _tenant.Tenant).ToList().AsReadOnly();
    }

    protected void RemoveTenantWhere(Func<TEntity, bool> predicate)
    {
        ArgumentNullException.ThrowIfNull(predicate);

        lock (SyncRoot)
        {
            var entities = TenantValues()
                .Where(predicate)
                .ToArray();

            foreach (var entity in entities)
            {
                RemoveCore(GetKey(entity), entity.Version, _ => { });
            }
        }
    }
}
