using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Tests.Unit.Users.Contracts;
using CodeBeam.UltimateAuth.Users.EntityFrameworkCore;
using CodeBeam.UltimateAuth.Users.Reference;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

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
}
