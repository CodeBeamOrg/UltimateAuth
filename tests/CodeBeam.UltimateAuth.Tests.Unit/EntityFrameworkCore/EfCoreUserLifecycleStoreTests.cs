using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using CodeBeam.UltimateAuth.Users.EntityFrameworkCore;
using CodeBeam.UltimateAuth.Users.Reference;
using Microsoft.Data.Sqlite;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class EfCoreUserLifecycleStoreTests : EfCoreTestBase
{
    private static UAuthUserDbContext CreateDb(SqliteConnection connection)
    {
        return CreateDbContext<UAuthUserDbContext>(connection, options => new UAuthUserDbContext(options));
    }

    [Fact]
    public async Task Add_And_Get_Should_Work()
    {
        using var connection = CreateOpenConnection();
        await using var db = CreateDb(connection);

        var tenant = TenantKeys.Single;
        var store = new EfCoreUserLifecycleStore<UAuthUserDbContext>(db, new TenantExecutionContext(tenant), new UAuthPaginationOptions());

        var userKey = UserKey.FromGuid(Guid.NewGuid());

        var lifecycle = UserLifecycle.Create(
            tenant,
            userKey,
            DateTimeOffset.UtcNow);

        await store.AddAsync(lifecycle, ct: TestContext.Current.CancellationToken);

        var result = await store.GetAsync(new UserLifecycleKey(tenant, userKey), ct: TestContext.Current.CancellationToken);

        Assert.NotNull(result);
        Assert.Equal(userKey, result!.UserKey);
        Assert.Equal(UserStatus.Active, result.Status);
    }

    [Fact]
    public async Task Exists_Should_Return_True_When_Exists()
    {
        using var connection = CreateOpenConnection();
        await using var db = CreateDb(connection);

        var tenant = TenantKeys.Single;
        var store = new EfCoreUserLifecycleStore<UAuthUserDbContext>(db, new TenantExecutionContext(tenant), new UAuthPaginationOptions());

        var userKey = UserKey.FromGuid(Guid.NewGuid());

        var lifecycle = UserLifecycle.Create(
            tenant,
            userKey,
            DateTimeOffset.UtcNow);

        await store.AddAsync(lifecycle, ct: TestContext.Current.CancellationToken);
        var exists = await store.ExistsAsync(new UserLifecycleKey(tenant, userKey), ct: TestContext.Current.CancellationToken);

        Assert.True(exists);
    }

    [Fact]
    public async Task Save_Should_Increment_Version()
    {
        using var connection = CreateOpenConnection();

        var tenant = TenantKeys.Single;
        var userKey = UserKey.FromGuid(Guid.NewGuid());

        var lifecycle = UserLifecycle.Create(
            tenant,
            userKey,
            DateTimeOffset.UtcNow);

        await using (var db1 = CreateDb(connection))
        {
            var store1 = new EfCoreUserLifecycleStore<UAuthUserDbContext>(db1, new TenantExecutionContext(tenant), new UAuthPaginationOptions());
            await store1.AddAsync(lifecycle, ct: TestContext.Current.CancellationToken);
        }

        await using (var db2 = CreateDb(connection))
        {
            var store2 = new EfCoreUserLifecycleStore<UAuthUserDbContext>(db2, new TenantExecutionContext(tenant), new UAuthPaginationOptions());
            var existing = await store2.GetAsync(new UserLifecycleKey(tenant, userKey), ct: TestContext.Current.CancellationToken);
            var updated = existing!.ChangeStatus(DateTimeOffset.UtcNow, UserStatus.Suspended);
            await store2.SaveAsync(updated, expectedVersion: 0, ct: TestContext.Current.CancellationToken);
        }

        await using (var db3 = CreateDb(connection))
        {
            var store3 = new EfCoreUserLifecycleStore<UAuthUserDbContext>(db3, new TenantExecutionContext(tenant), new UAuthPaginationOptions());
            var result = await store3.GetAsync(new UserLifecycleKey(tenant, userKey), ct: TestContext.Current.CancellationToken);

            Assert.Equal(1, result!.Version);
            Assert.Equal(UserStatus.Suspended, result.Status);
        }
    }

    [Fact]
    public async Task Save_With_Wrong_Version_Should_Throw()
    {
        using var connection = CreateOpenConnection();

        var tenant = TenantKeys.Single;
        var userKey = UserKey.FromGuid(Guid.NewGuid());

        var lifecycle = UserLifecycle.Create(
            tenant,
            userKey,
            DateTimeOffset.UtcNow);

        await using (var db1 = CreateDb(connection))
        {
            var store1 = new EfCoreUserLifecycleStore<UAuthUserDbContext>(db1, new TenantExecutionContext(tenant), new UAuthPaginationOptions());
            await store1.AddAsync(lifecycle, ct: TestContext.Current.CancellationToken);
        }

        await using (var db2 = CreateDb(connection))
        {
            var store2 = new EfCoreUserLifecycleStore<UAuthUserDbContext>(db2, new TenantExecutionContext(tenant), new UAuthPaginationOptions());
            var existing = await store2.GetAsync(new UserLifecycleKey(tenant, userKey), ct: TestContext.Current.CancellationToken);
            var updated = existing!.ChangeStatus(DateTimeOffset.UtcNow, UserStatus.Suspended);

            await Assert.ThrowsAsync<UAuthConcurrencyException>(() =>
                store2.SaveAsync(updated, expectedVersion: 999, ct: TestContext.Current.CancellationToken));
        }
    }

    [Fact]
    public async Task Should_Not_See_Data_From_Other_Tenant()
    {
        using var connection = CreateOpenConnection();
        await using var db = CreateDb(connection);

        var tenant1 = TenantKeys.Single;
        var tenant2 = TenantKey.FromInternal("tenant-2");

        var store1 = new EfCoreUserLifecycleStore<UAuthUserDbContext>(db, new TenantExecutionContext(tenant1), new UAuthPaginationOptions());
        var store2 = new EfCoreUserLifecycleStore<UAuthUserDbContext>(db, new TenantExecutionContext(tenant2), new UAuthPaginationOptions());

        var userKey = UserKey.FromGuid(Guid.NewGuid());

        var lifecycle = UserLifecycle.Create(
            tenant1,
            userKey,
            DateTimeOffset.UtcNow);

        await store1.AddAsync(lifecycle, ct: TestContext.Current.CancellationToken);

        var result = await store2.GetAsync(new UserLifecycleKey(tenant2, userKey), ct: TestContext.Current.CancellationToken);

        Assert.Null(result);
    }

    [Fact]
    public async Task Soft_Delete_Should_Work()
    {
        using var connection = CreateOpenConnection();
        await using var db = CreateDb(connection);

        var tenant = TenantKeys.Single;
        var store = new EfCoreUserLifecycleStore<UAuthUserDbContext>(db, new TenantExecutionContext(tenant), new UAuthPaginationOptions());

        var userKey = UserKey.FromGuid(Guid.NewGuid());

        var lifecycle = UserLifecycle.Create(
            tenant,
            userKey,
            DateTimeOffset.UtcNow);

        await store.AddAsync(lifecycle, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new UserLifecycleKey(tenant, userKey),
            expectedVersion: 0,
            DateTimeOffset.UtcNow, ct: TestContext.Current.CancellationToken);

        var result = await store.GetAsync(new UserLifecycleKey(tenant, userKey), ct: TestContext.Current.CancellationToken);

        Assert.NotNull(result);
        Assert.NotNull(result!.DeletedAt);
    }

    [Fact]
    public async Task Delete_Should_Increment_SecurityVersion()
    {
        using var connection = CreateOpenConnection();

        var ct = TestContext.Current.CancellationToken;
        var tenant = TenantKeys.Single;
        var userKey = UserKey.FromGuid(Guid.NewGuid());
        var key = new UserLifecycleKey(tenant, userKey);
        var now = DateTimeOffset.UtcNow;
        var deletedAt = now.AddMinutes(1);

        var lifecycle = UserLifecycle.Create(
            tenant,
            userKey,
            now);

        var initialVersion = lifecycle.Version;
        var initialSecurityVersion = lifecycle.SecurityVersion;

        await using (var db1 = CreateDb(connection))
        {
            var store = new EfCoreUserLifecycleStore<UAuthUserDbContext>(
                db1,
                new TenantExecutionContext(tenant),
                new UAuthPaginationOptions());

            await store.AddAsync(lifecycle, ct);
        }

        await using (var db2 = CreateDb(connection))
        {
            var store = new EfCoreUserLifecycleStore<UAuthUserDbContext>(
                db2,
                new TenantExecutionContext(tenant),
                new UAuthPaginationOptions());

            var existing = await store.GetAsync(key, ct);

            Assert.NotNull(existing);

            await store.DeleteAsync(
                key,
                existing.Version,
                deletedAt,
                ct);
        }

        await using (var db3 = CreateDb(connection))
        {
            var store = new EfCoreUserLifecycleStore<UAuthUserDbContext>(
                db3,
                new TenantExecutionContext(tenant),
                new UAuthPaginationOptions());

            var result = await store.GetAsync(key, ct);

            Assert.NotNull(result);
            Assert.True(result.IsDeleted);
            Assert.Equal(deletedAt, result.DeletedAt);
            Assert.Equal(initialVersion + 1, result.Version);
            Assert.Equal(initialSecurityVersion + 1, result.SecurityVersion);
        }
    }
}
