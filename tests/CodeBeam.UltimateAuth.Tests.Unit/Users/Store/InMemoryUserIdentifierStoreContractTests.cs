using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.InMemory;
using CodeBeam.UltimateAuth.Tests.Unit.Users.Contracts;
using CodeBeam.UltimateAuth.Users.InMemory;
using CodeBeam.UltimateAuth.Users.Reference;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public sealed class InMemoryUserIdentifierStoreContractTests : UserIdentifierStoreContractTests
{
    protected override Task<IUserIdentifierStoreTestDatabase> CreateDatabaseAsync()
    {
        return Task.FromResult<IUserIdentifierStoreTestDatabase>(
            new Database());
    }

    private sealed class Database : IUserIdentifierStoreTestDatabase
    {
        private readonly Dictionary<TenantKey, IUserIdentifierStore> _stores = [];

        private readonly InMemoryAtomicContextAccessor _atomicContext = new();

        private readonly InMemoryAtomicCoordinator _coordinator = new();

        public IUserIdentifierStore CreateStore(TenantKey tenant)
        {
            if (_stores.TryGetValue(tenant, out var existing))
                return existing;

            var store = new InMemoryUserIdentifierStore(
                new TenantExecutionContext(tenant),
                _atomicContext, new UAuthPaginationOptions());

            _stores.Add(tenant, store);

            return store;
        }

        public Task ExecuteAtomicAsync(Func<CancellationToken, Task> operation, CancellationToken ct = default)
        {
            var executor = new InMemoryUAuthAtomicExecutor(_coordinator, _atomicContext);
            return executor.ExecuteAsync(operation, UAuthAtomicRequirement.Serializable, ct);
        }

        public ValueTask DisposeAsync()
            => ValueTask.CompletedTask;
    }
}
