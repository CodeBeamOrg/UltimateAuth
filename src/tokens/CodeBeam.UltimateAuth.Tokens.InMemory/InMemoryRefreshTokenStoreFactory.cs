using System.Collections.Concurrent;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.InMemory;

namespace CodeBeam.UltimateAuth.Tokens.InMemory;

public sealed class InMemoryRefreshTokenStoreFactory : IRefreshTokenStoreFactory
{
    private readonly ConcurrentDictionary<TenantKey, InMemoryRefreshTokenStore> _stores = new();

    private readonly InMemoryAtomicContextAccessor _atomicContext;

    public InMemoryRefreshTokenStoreFactory(InMemoryAtomicContextAccessor atomicContext)
    {
        _atomicContext = atomicContext;
    }

    public IRefreshTokenStore Create(TenantKey tenant)
    {
        return _stores.GetOrAdd(tenant, t => new InMemoryRefreshTokenStore(t, _atomicContext));
    }
}
