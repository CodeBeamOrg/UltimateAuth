using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Tests.Unit.Users.Contracts;
using CodeBeam.UltimateAuth.Users.EntityFrameworkCore;
using CodeBeam.UltimateAuth.Users.Reference;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public sealed class EfCoreUserIdentifierStoreContractTests : UserIdentifierStoreContractTests
{
    private readonly IUAuthPaginationPolicy _pagination = new UAuthPaginationOptions();

    protected override async Task<IUserIdentifierStoreTestDatabase> CreateDatabaseAsync()
    {
        var db = new Database(_pagination);
        await db.InitializeAsync();
        return db;
    }

    private sealed class Database : IUserIdentifierStoreTestDatabase
    {
        private readonly SqliteConnection _connection;
        private readonly UAuthUserDbContext _db;
        private readonly IUAuthPaginationPolicy _pagination;

        public Database(IUAuthPaginationPolicy pagination)
        {
            _connection = new SqliteConnection("Data Source=:memory:");

            var options =
                new DbContextOptionsBuilder<UAuthUserDbContext>()
                    .UseSqlite(_connection)
                    .Options;

            _db = new UAuthUserDbContext(options);
            _pagination = pagination;
        }

        public async Task InitializeAsync()
        {
            await _connection.OpenAsync();
            await _db.Database.EnsureCreatedAsync();
        }

        public IUserIdentifierStore CreateStore(TenantKey tenant)
        {
            return new EfCoreUserIdentifierStore<UAuthUserDbContext>(_db, new TenantExecutionContext(tenant), _pagination);
        }

        public async Task ExecuteAtomicAsync(Func<CancellationToken, Task> operation, CancellationToken ct = default)
        {
            await using var transaction = await _db.Database.BeginTransactionAsync(System.Data.IsolationLevel.Serializable, ct);

            try
            {
                await operation(ct);
                await transaction.CommitAsync(ct);
            }
            catch
            {
                await transaction.RollbackAsync(CancellationToken.None);
                _db.ChangeTracker.Clear();

                throw;
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _db.DisposeAsync();
            await _connection.DisposeAsync();
        }

        
    }

    public sealed class RetryEnabledExecutionStrategy : ExecutionStrategy
    {
        public RetryEnabledExecutionStrategy(
            ExecutionStrategyDependencies dependencies)
            : base(
                dependencies,
                maxRetryCount: 1,
                maxRetryDelay: TimeSpan.FromSeconds(1))
        {
        }

        protected override bool ShouldRetryOn(Exception exception)
        {
            return false;
        }
    }

    [Fact]
    public async Task SetPrimaryAsync_WhenStandaloneWithRetryEnabled_ReplacesPrimaryAtomically()
    {
        var ct = TestContext.Current.CancellationToken;

        await using var connection =
            new SqliteConnection("Data Source=:memory:");

        await connection.OpenAsync(ct);

        var options =
            new DbContextOptionsBuilder<UAuthUserDbContext>()
                .UseSqlite(
                    connection,
                    sqlite => sqlite.ExecutionStrategy(
                        dependencies =>
                            new RetryEnabledExecutionStrategy(dependencies)))
                .Options;

        await using var db = new UAuthUserDbContext(options);

        await db.Database.EnsureCreatedAsync(ct);

        var store =
            new EfCoreUserIdentifierStore<UAuthUserDbContext>(
                db,
                new TenantExecutionContext(TenantA),
                _pagination);

        var user = UserKey.New();

        var original = CreateIdentifier(
            TenantA,
            user,
            value: "original@example.com",
            normalizedValue: "ORIGINAL@EXAMPLE.COM",
            isPrimary: true);

        var replacement = CreateIdentifier(
            TenantA,
            user,
            value: "replacement@example.com",
            normalizedValue: "REPLACEMENT@EXAMPLE.COM");

        await store.AddAsync(original, ct);
        await store.AddAsync(replacement, ct);

        // Ensure that the intended execution strategy is active.
        Assert.True(
            db.Database.CreateExecutionStrategy().RetriesOnFailure);

        Assert.Null(db.Database.CurrentTransaction);

        var changedAt = Now.AddHours(1);

        // Standalone execution: no outer atomic executor
        // and no externally managed transaction.
        await store.SetPrimaryAsync(
            replacement.Id,
            expectedVersion: 0,
            changedAt,
            ct);

        Assert.Null(db.Database.CurrentTransaction);

        // Verify persisted state using a fresh context.
        await using var verifyDb =
            new UAuthUserDbContext(options);

        var verifyStore =
            new EfCoreUserIdentifierStore<UAuthUserDbContext>(
                verifyDb,
                new TenantExecutionContext(TenantA),
                _pagination);

        var persistedOriginal = await verifyStore.GetByIdAsync(
            original.Id,
            ct);

        var persistedReplacement = await verifyStore.GetByIdAsync(
            replacement.Id,
            ct);

        Assert.NotNull(persistedOriginal);
        Assert.False(persistedOriginal.IsPrimary);
        Assert.Equal(1, persistedOriginal.Version);
        Assert.Equal(changedAt, persistedOriginal.UpdatedAt);

        Assert.NotNull(persistedReplacement);
        Assert.True(persistedReplacement.IsPrimary);
        Assert.Equal(1, persistedReplacement.Version);
        Assert.Equal(changedAt, persistedReplacement.UpdatedAt);

        var identifiers = await verifyStore.GetByUserAsync(
            user,
            ct);

        Assert.Single(identifiers, x => x.IsPrimary);
    }
}
