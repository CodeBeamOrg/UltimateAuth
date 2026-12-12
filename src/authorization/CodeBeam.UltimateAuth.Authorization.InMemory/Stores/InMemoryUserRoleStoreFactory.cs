using System.Collections.Concurrent;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.InMemory;

namespace CodeBeam.UltimateAuth.Authorization.InMemory;

public sealed class InMemoryUserRoleStoreFactory : IUserRoleStoreFactory
{
    private readonly InMemoryAtomicContextAccessor _atomicContext;

    private readonly ConcurrentDictionary<TenantKey, InMemoryUserRoleStore> _stores = new();

    public InMemoryUserRoleStoreFactory(InMemoryAtomicContextAccessor atomicContext)
    {
        _atomicContext = atomicContext;
    }

    public IUserRoleStore Create(TenantKey tenant)
    {
        return _stores.GetOrAdd(tenant, t => new InMemoryUserRoleStore(new TenantExecutionContext(t), _atomicContext));
    }
}
