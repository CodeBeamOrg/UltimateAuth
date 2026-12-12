using System.Collections.Concurrent;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.InMemory;

namespace CodeBeam.UltimateAuth.Sessions.InMemory;

public sealed class InMemorySessionStoreFactory : ISessionStoreFactory
{
    private readonly ConcurrentDictionary<TenantKey, InMemorySessionStore> _kernels = new();

    private readonly InMemoryAtomicContextAccessor _atomicContext;

    public InMemorySessionStoreFactory(InMemoryAtomicContextAccessor atomicContext)
    {
        _atomicContext = atomicContext;
    }

    public ISessionStore Create(TenantKey tenant)
    {
        return _kernels.GetOrAdd(tenant, t => new InMemorySessionStore(t, _atomicContext));
    }
}
