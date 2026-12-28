using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.InMemory;
using CodeBeam.UltimateAuth.Sessions.InMemory;
using CodeBeam.UltimateAuth.Tests.Unit.Sessions.Contracts;

public sealed class InMemorySessionStoreLifecycleContractTests
    : SessionStoreLifecycleContractTests
{
    protected override Task<ISessionStoreTestDatabase>
        CreateDatabaseAsync()
        => Task.FromResult<ISessionStoreTestDatabase>(
            new Database());

    private sealed class Database
        : ISessionStoreTestDatabase
    {
        private readonly InMemorySessionStoreFactory _factory = new(new InMemoryAtomicContextAccessor());

        public ISessionStore CreateStore(TenantKey tenant)
            => _factory.Create(tenant);

        public ValueTask DisposeAsync()
            => ValueTask.CompletedTask;
    }

    [Fact]
    public async Task ExecuteAsync_WhenCommittedStateChanges_RejectsStaleTransaction()
    {
        await using var db = await CreateDatabaseAsync();

        var store = db.CreateStore(Tenant);
        var ct = TestContext.Current.CancellationToken;

        var graph = await CreateGraphAsync(store);

        var timeout = TimeSpan.FromSeconds(10);
        var gate = new AsyncOperationGate("session purge staged before commit", timeout);

        var transactionTask = Task.Run(
            () => store.ExecuteAsync(async token =>
            {
                await store.PurgeByUserAsync(
                    graph.UserA,
                    token);

                await gate.ReachAsync(token);

            }, ct),
            ct);

        var revokedAt = Now.AddMinutes(30);

        Exception? failure = null;
        try
        {
            await gate.WaitUntilReachedAsync(ct);

            // Write outside the transaction's ambient context.
            var revoked = await store.RevokeSessionAsync(
                graph.SessionB11.SessionId,
                revokedAt,
                ct);

            Assert.True(revoked);
        }
        catch (Exception ex)
        {
            failure = ex;
            throw;
        }
        finally
        {
            gate.Release();
            if (failure is not null)
                await TestOperation.DrainAsync(transactionTask, "session purge transaction", timeout, failure);
        }

        var exception = await Assert.ThrowsAsync<UAuthConcurrencyException>(
            () => TestOperation.DrainAsync(transactionTask, "session purge transaction", timeout));

        Assert.Equal(
            "session_store_concurrency_conflict",
            exception.Code);

        // Stale transaction must not purge User A.
        Assert.NotNull(
            await store.GetRootByIdAsync(
                graph.RootA.RootId, ct));

        Assert.NotNull(
            await store.GetChainAsync(
                graph.ChainA1.ChainId, ct));

        Assert.NotNull(
            await store.GetSessionAsync(
                graph.SessionA12.SessionId, ct));

        // Concurrent committed write must survive.
        var sessionB = await store.GetSessionAsync(
            graph.SessionB11.SessionId, ct);

        var chainB = await store.GetChainAsync(
            graph.ChainB1.ChainId, ct);

        Assert.NotNull(sessionB);
        Assert.NotNull(chainB);

        Assert.True(sessionB.IsRevoked);
        Assert.Equal(revokedAt, sessionB.RevokedAt);
        Assert.Null(chainB.ActiveSessionId);

        // Retry against the current committed revision.
        await store.ExecuteAsync(
            token => store.PurgeByUserAsync(
                graph.UserA,
                token),
            ct);

        Assert.Null(
            await store.GetRootByIdAsync(
                graph.RootA.RootId, ct));

        sessionB = await store.GetSessionAsync(
            graph.SessionB11.SessionId, ct);

        Assert.NotNull(sessionB);
        Assert.True(sessionB.IsRevoked);
        Assert.Equal(revokedAt, sessionB.RevokedAt);
    }

    [Fact]
    public async Task PurgeByUserAsync_WhenOuterAtomicContextRollsBack_RestoresLineage()
    {
        var accessor = new InMemoryAtomicContextAccessor();
        var factory = new InMemorySessionStoreFactory(accessor);
        var store = factory.Create(Tenant);

        var ct = TestContext.Current.CancellationToken;

        var graph = await CreateGraphAsync(store);

        var atomic = new InMemoryAtomicContext();

        accessor.Current = atomic;

        try
        {
            // The session store transaction succeeds.
            await store.ExecuteAsync(
                token => store.PurgeByUserAsync(
                    graph.UserA,
                    token),
                ct);

            Assert.Null(
                await store.GetRootByIdAsync(
                    graph.RootA.RootId, ct));

            Assert.Null(
                await store.GetChainAsync(
                    graph.ChainA1.ChainId, ct));

            Assert.Null(
                await store.GetSessionAsync(
                    graph.SessionA12.SessionId, ct));

            // A later operation in the outer atomic context fails.
            atomic.Rollback();
        }
        finally
        {
            accessor.Current = null;
        }

        var root = await store.GetRootByIdAsync(
            graph.RootA.RootId, ct);

        var chainA1 = await store.GetChainAsync(
            graph.ChainA1.ChainId, ct);

        var chainA2 = await store.GetChainAsync(
            graph.ChainA2.ChainId, ct);

        var sessionA11 = await store.GetSessionAsync(
            graph.SessionA11.SessionId, ct);

        var sessionA12 = await store.GetSessionAsync(
            graph.SessionA12.SessionId, ct);

        var sessionA21 = await store.GetSessionAsync(
            graph.SessionA21.SessionId, ct);

        Assert.NotNull(root);
        Assert.NotNull(chainA1);
        Assert.NotNull(chainA2);
        Assert.NotNull(sessionA11);
        Assert.NotNull(sessionA12);
        Assert.NotNull(sessionA21);

        Assert.False(root.IsRevoked);
        Assert.False(chainA1.IsRevoked);
        Assert.False(chainA2.IsRevoked);
        Assert.False(sessionA11.IsRevoked);
        Assert.False(sessionA12.IsRevoked);
        Assert.False(sessionA21.IsRevoked);

        Assert.Equal(graph.RootA.Version, root.Version);
        Assert.Equal(graph.ChainA1.Version, chainA1.Version);
        Assert.Equal(graph.ChainA2.Version, chainA2.Version);

        Assert.Equal(graph.SessionA11.Version, sessionA11.Version);
        Assert.Equal(graph.SessionA12.Version, sessionA12.Version);
        Assert.Equal(graph.SessionA21.Version, sessionA21.Version);

        Assert.Equal(
            graph.SessionA12.SessionId,
            chainA1.ActiveSessionId);

        Assert.Equal(
            graph.SessionA21.SessionId,
            chainA2.ActiveSessionId);

        // The store must remain usable after atomic rollback.
        await store.ExecuteAsync(
            token => store.PurgeByUserAsync(
                graph.UserA,
                token),
            ct);

        Assert.Null(
            await store.GetRootByIdAsync(
                graph.RootA.RootId, ct));
    }

    [Fact]
    public async Task MultipleSessionTransactions_WhenAtomicContextRollsBack_RestoresOriginalState()
    {
        var accessor = new InMemoryAtomicContextAccessor();
        var factory = new InMemorySessionStoreFactory(accessor);
        var store = factory.Create(Tenant);

        var ct = TestContext.Current.CancellationToken;

        var graph = await CreateGraphAsync(store);

        var atomic = new InMemoryAtomicContext();

        accessor.Current = atomic;

        try
        {
            // First committed transaction: revoke User A's lineage.
            await store.ExecuteAsync(
                token => store.RevokeRootCascadeAsync(
                    graph.UserA,
                    Now.AddMinutes(30),
                    token),
                ct);

            var revokedRoot = await store.GetRootByIdAsync(
                graph.RootA.RootId, ct);

            Assert.NotNull(revokedRoot);
            Assert.True(revokedRoot.IsRevoked);

            // Second committed transaction: purge User A.
            await store.ExecuteAsync(
                token => store.PurgeByUserAsync(
                    graph.UserA,
                    token),
                ct);

            Assert.Null(
                await store.GetRootByIdAsync(
                    graph.RootA.RootId, ct));

            // Third committed transaction: revoke User B.
            await store.ExecuteAsync(
                token => store.RevokeRootCascadeAsync(
                    graph.UserB,
                    Now.AddMinutes(40),
                    token),
                ct);

            var revokedRootB = await store.GetRootByIdAsync(
                graph.RootB.RootId, ct);

            Assert.NotNull(revokedRootB);
            Assert.True(revokedRootB.IsRevoked);

            atomic.Rollback();
        }
        finally
        {
            accessor.Current = null;
        }

        var rootA = await store.GetRootByIdAsync(
            graph.RootA.RootId, ct);

        var rootB = await store.GetRootByIdAsync(
            graph.RootB.RootId, ct);

        Assert.NotNull(rootA);
        Assert.NotNull(rootB);

        Assert.False(rootA.IsRevoked);
        Assert.False(rootB.IsRevoked);

        Assert.Equal(graph.RootA.Version, rootA.Version);
        Assert.Equal(graph.RootB.Version, rootB.Version);

        Assert.Equal(
            graph.RootA.SecurityVersion,
            rootA.SecurityVersion);

        Assert.Equal(
            graph.RootB.SecurityVersion,
            rootB.SecurityVersion);

        var chainsA = await store.GetChainsByUserAsync(
            graph.UserA,
            includeHistoricalRoots: true,
            ct: ct);

        var chainsB = await store.GetChainsByUserAsync(
            graph.UserB,
            includeHistoricalRoots: true,
            ct: ct);

        Assert.Equal(2, chainsA.Count);
        Assert.Single(chainsB);

        Assert.All(chainsA, chain => Assert.False(chain.IsRevoked));
        Assert.All(chainsB, chain => Assert.False(chain.IsRevoked));

        var chainA1 = await store.GetChainAsync(
            graph.ChainA1.ChainId, ct);

        var chainA2 = await store.GetChainAsync(
            graph.ChainA2.ChainId, ct);

        var chainB1 = await store.GetChainAsync(
            graph.ChainB1.ChainId, ct);

        Assert.NotNull(chainA1);
        Assert.NotNull(chainA2);
        Assert.NotNull(chainB1);

        Assert.Equal(
            graph.SessionA12.SessionId,
            chainA1.ActiveSessionId);

        Assert.Equal(
            graph.SessionA21.SessionId,
            chainA2.ActiveSessionId);

        Assert.Equal(
            graph.SessionB11.SessionId,
            chainB1.ActiveSessionId);

        var sessions = new[]
        {
        graph.SessionA11,
        graph.SessionA12,
        graph.SessionA21,
        graph.SessionB11
    };

        foreach (var original in sessions)
        {
            var persisted = await store.GetSessionAsync(
                original.SessionId, ct);

            Assert.NotNull(persisted);
            Assert.False(persisted.IsRevoked);
            Assert.Equal(original.Version, persisted.Version);
        }
    }

    [Fact]
    public async Task AtomicRollback_WhenCommittedRevisionHasChanged_ThrowsConcurrency()
    {
        var accessor = new InMemoryAtomicContextAccessor();
        var factory = new InMemorySessionStoreFactory(accessor);
        var store = factory.Create(Tenant);

        var ct = TestContext.Current.CancellationToken;

        var graph = await CreateGraphAsync(store);

        var atomic = new InMemoryAtomicContext();

        accessor.Current = atomic;

        try
        {
            await store.ExecuteAsync(
                token => store.PurgeByUserAsync(
                    graph.UserA,
                    token),
                ct);
        }
        finally
        {
            accessor.Current = null;
        }

        // A separate operation modifies the committed state.
        var revokedAt = Now.AddMinutes(30);

        var revoked = await store.RevokeSessionAsync(
            graph.SessionB11.SessionId,
            revokedAt,
            ct);

        Assert.True(revoked);

        // Rolling back an outdated snapshot must be rejected.
        var exception = Assert.Throws<AggregateException>(
            () => atomic.Rollback());

        var conflict = Assert.IsType<UAuthConcurrencyException>(
            Assert.Single(exception.InnerExceptions));

        Assert.Equal(
            "session_store_rollback_conflict",
            conflict.Code);

        // The stale snapshot must not be restored.
        Assert.Null(
            await store.GetRootByIdAsync(
                graph.RootA.RootId, ct));

        Assert.Null(
            await store.GetChainAsync(
                graph.ChainA1.ChainId, ct));

        Assert.Null(
            await store.GetSessionAsync(
                graph.SessionA12.SessionId, ct));

        // The newer committed write must survive.
        var sessionB = await store.GetSessionAsync(
            graph.SessionB11.SessionId, ct);

        var chainB = await store.GetChainAsync(
            graph.ChainB1.ChainId, ct);

        Assert.NotNull(sessionB);
        Assert.NotNull(chainB);

        Assert.True(sessionB.IsRevoked);
        Assert.Equal(revokedAt, sessionB.RevokedAt);
        Assert.Null(chainB.ActiveSessionId);
    }
}
