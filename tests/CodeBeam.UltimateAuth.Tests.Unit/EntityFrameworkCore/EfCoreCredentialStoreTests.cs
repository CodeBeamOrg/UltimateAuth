using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.Credentials.EntityFrameworkCore;
using CodeBeam.UltimateAuth.Credentials.Reference;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.Data.Sqlite;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class EfCoreCredentialStoreTests : EfCoreTestBase
{
    private static UAuthCredentialDbContext CreateDb(SqliteConnection connection)
    {
        return CreateDbContext<UAuthCredentialDbContext>(connection, options => new UAuthCredentialDbContext(options));
    }

    [Fact]
    public async Task Add_And_Get_Should_Work()
    {
        using var connection = CreateOpenConnection();
        await using var db = CreateDb(connection);

        var tenant = TenantKeys.Single;
        var store = new EfCorePasswordCredentialStore<UAuthCredentialDbContext>(
            db,
            new TenantExecutionContext(tenant));

        var userKey = UserKey.FromGuid(Guid.NewGuid());

        var hasher = new TestPasswordHasher();
        var passwordHash = hasher.Hash("123456");

        var credential = PasswordCredential.Create(
            Guid.NewGuid(),
            tenant,
            userKey,
            passwordHash,
            CredentialSecurityState.Active(),
            new CredentialMetadata(),
            DateTimeOffset.UtcNow);

        await store.AddAsync(credential, ct: TestContext.Current.CancellationToken);

        var result = await store.GetAsync(new CredentialKey(tenant, credential.Id), ct: TestContext.Current.CancellationToken);

        Assert.NotNull(result);

        Assert.True(hasher.Verify(result.SecretHash, "123456"));
    }

    [Fact]
    public async Task Exists_Should_Return_True_When_Exists()
    {
        using var connection = CreateOpenConnection();
        await using var db = CreateDb(connection);

        var tenant = TenantKeys.Single;
        var store = new EfCorePasswordCredentialStore<UAuthCredentialDbContext>(
            db, new TenantExecutionContext(tenant));

        var userKey = UserKey.FromGuid(Guid.NewGuid());

        var hasher = new TestPasswordHasher();
        var hash = hasher.Hash("123");

        var credential = PasswordCredential.Create(
            Guid.NewGuid(),
            tenant,
            userKey,
            hash,
            CredentialSecurityState.Active(),
            new CredentialMetadata(),
            DateTimeOffset.UtcNow);

        await store.AddAsync(credential, ct: TestContext.Current.CancellationToken);

        var exists = await store.ExistsAsync(new CredentialKey(tenant, credential.Id), ct: TestContext.Current.CancellationToken);

        Assert.True(exists);
    }

    [Fact]
    public async Task Save_Should_Increment_Version_And_Update_Hash()
    {
        using var connection = CreateOpenConnection();

        var tenant = TenantKeys.Single;
        var userKey = UserKey.FromGuid(Guid.NewGuid());
        var hasher = new TestPasswordHasher();

        var credential = PasswordCredential.Create(
            Guid.NewGuid(),
            tenant,
            userKey,
            hasher.Hash("old"),
            CredentialSecurityState.Active(),
            new CredentialMetadata(),
            DateTimeOffset.UtcNow);

        await using (var db1 = CreateDb(connection))
        {
            var store = new EfCorePasswordCredentialStore<UAuthCredentialDbContext>(db1, new TenantExecutionContext(tenant));
            await store.AddAsync(credential, ct: TestContext.Current.CancellationToken);
        }

        await using (var db2 = CreateDb(connection))
        {
            var store = new EfCorePasswordCredentialStore<UAuthCredentialDbContext>(db2, new TenantExecutionContext(tenant));

            var existing = await store.GetAsync(new CredentialKey(tenant, credential.Id), ct: TestContext.Current.CancellationToken);

            var updated = existing!.ChangeSecret(hasher.Hash("new"), DateTimeOffset.UtcNow);

            await store.SaveAsync(updated, expectedVersion: 0, ct: TestContext.Current.CancellationToken);
        }

        await using (var db3 = CreateDb(connection))
        {
            var store = new EfCorePasswordCredentialStore<UAuthCredentialDbContext>(db3, new TenantExecutionContext(tenant));

            var result = await store.GetAsync(new CredentialKey(tenant, credential.Id), ct: TestContext.Current.CancellationToken);

            Assert.Equal(1, result!.Version);
            Assert.True(hasher.Verify(result.SecretHash, "new"));
        }
    }

    [Fact]
    public async Task Save_With_Wrong_Version_Should_Throw()
    {
        using var connection = CreateOpenConnection();

        var tenant = TenantKeys.Single;
        var userKey = UserKey.FromGuid(Guid.NewGuid());
        var hasher = new TestPasswordHasher();

        var credential = PasswordCredential.Create(
            Guid.NewGuid(),
            tenant,
            userKey,
            hasher.Hash("123"),
            CredentialSecurityState.Active(),
            new CredentialMetadata(),
            DateTimeOffset.UtcNow);

        await using (var db1 = CreateDb(connection))
        {
            var store = new EfCorePasswordCredentialStore<UAuthCredentialDbContext>(db1, new TenantExecutionContext(tenant));
            await store.AddAsync(credential, ct: TestContext.Current.CancellationToken);
        }

        await using (var db2 = CreateDb(connection))
        {
            var store = new EfCorePasswordCredentialStore<UAuthCredentialDbContext>(db2, new TenantExecutionContext(tenant));

            var existing = await store.GetAsync(new CredentialKey(tenant, credential.Id), ct: TestContext.Current.CancellationToken);
            var updated = existing!.ChangeSecret(hasher.Hash("new"), DateTimeOffset.UtcNow);

            await Assert.ThrowsAsync<UAuthConcurrencyException>(() =>
                store.SaveAsync(updated, expectedVersion: 999, ct: TestContext.Current.CancellationToken));
        }
    }

    [Fact]
    public async Task Should_Not_See_Data_From_Other_Tenant()
    {
        using var connection = CreateOpenConnection();
        await using var db = CreateDb(connection);

        var tenant1 = TenantKeys.Single;
        var tenant2 = TenantKey.FromInternal("tenant-2");

        var hasher = new TestPasswordHasher();

        var store1 = new EfCorePasswordCredentialStore<UAuthCredentialDbContext>(db, new TenantExecutionContext(tenant1));
        var store2 = new EfCorePasswordCredentialStore<UAuthCredentialDbContext>(db, new TenantExecutionContext(tenant2));

        var userKey = UserKey.FromGuid(Guid.NewGuid());

        var credential = PasswordCredential.Create(
            Guid.NewGuid(),
            tenant1,
            userKey,
            hasher.Hash("123"),
            CredentialSecurityState.Active(),
            new CredentialMetadata(),
            DateTimeOffset.UtcNow);

        await store1.AddAsync(credential, ct: TestContext.Current.CancellationToken);

        var result = await store2.GetAsync(new CredentialKey(tenant2, credential.Id), ct: TestContext.Current.CancellationToken);

        Assert.Null(result);
    }

    [Fact]
    public async Task Soft_Delete_Should_Work()
    {
        using var connection = CreateOpenConnection();
        await using var db = CreateDb(connection);

        var tenant = TenantKeys.Single;
        var hasher = new TestPasswordHasher();

        var store = new EfCorePasswordCredentialStore<UAuthCredentialDbContext>(db, new TenantExecutionContext(tenant));

        var userKey = UserKey.FromGuid(Guid.NewGuid());

        var credential = PasswordCredential.Create(
            Guid.NewGuid(),
            tenant,
            userKey,
            hasher.Hash("123"),
            CredentialSecurityState.Active(),
            new CredentialMetadata(),
            DateTimeOffset.UtcNow);

        await store.AddAsync(credential, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new CredentialKey(tenant, credential.Id),
            expectedVersion: 0,
            DateTimeOffset.UtcNow, ct: TestContext.Current.CancellationToken);

        var result = await store.GetAsync(new CredentialKey(tenant, credential.Id), ct: TestContext.Current.CancellationToken);

        Assert.NotNull(result);
        Assert.NotNull(result!.DeletedAt);
    }

    [Fact]
    public async Task Revoke_Should_Persist()
    {
        using var connection = CreateOpenConnection();

        var ct = TestContext.Current.CancellationToken;
        var tenant = TenantKeys.Single;
        var userKey = UserKey.FromGuid(Guid.NewGuid());
        var hasher = new TestPasswordHasher();

        var now = DateTimeOffset.UtcNow;
        var revokedAt = now.AddMinutes(1);

        var credential = PasswordCredential.Create(
            Guid.NewGuid(),
            tenant,
            userKey,
            hasher.Hash("123"),
            CredentialSecurityState.Active(),
            new CredentialMetadata(),
            now);

        var key = new CredentialKey(tenant, credential.Id);
        var initialVersion = credential.Version;

        await using (var db1 = CreateDb(connection))
        {
            var store = new EfCorePasswordCredentialStore<UAuthCredentialDbContext>(
                db1,
                new TenantExecutionContext(tenant));

            await store.AddAsync(credential, ct);
        }

        await using (var db2 = CreateDb(connection))
        {
            var store = new EfCorePasswordCredentialStore<UAuthCredentialDbContext>(
                db2,
                new TenantExecutionContext(tenant));

            var existing = await store.GetAsync(key, ct);

            Assert.NotNull(existing);

            await store.RevokeAsync(
                key,
                revokedAt,
                existing.Version,
                ct);
        }

        await using (var db3 = CreateDb(connection))
        {
            var store = new EfCorePasswordCredentialStore<UAuthCredentialDbContext>(
                db3,
                new TenantExecutionContext(tenant));

            var result = await store.GetAsync(key, ct);

            Assert.NotNull(result);
            Assert.True(result.IsRevoked);
            Assert.False(result.IsDeleted);
            Assert.Equal(revokedAt, result.Security.RevokedAt);
            Assert.Equal(initialVersion + 1, result.Version);
            Assert.Equal(credential.SecretHash, result.SecretHash);
        }
    }

    [Fact]
    public async Task ChangeSecret_Should_Update_SecurityState()
    {
        using var connection = CreateOpenConnection();

        var tenant = TenantKeys.Single;
        var userKey = UserKey.FromGuid(Guid.NewGuid());
        var hasher = new TestPasswordHasher();

        var credential = PasswordCredential.Create(
            Guid.NewGuid(),
            tenant,
            userKey,
            hasher.Hash("old"),
            CredentialSecurityState.Active(),
            new CredentialMetadata(),
            DateTimeOffset.UtcNow);

        await using (var db1 = CreateDb(connection))
        {
            var store = new EfCorePasswordCredentialStore<UAuthCredentialDbContext>(db1, new TenantExecutionContext(tenant));
            await store.AddAsync(credential, ct: TestContext.Current.CancellationToken);
        }

        await using (var db2 = CreateDb(connection))
        {
            var store = new EfCorePasswordCredentialStore<UAuthCredentialDbContext>(db2, new TenantExecutionContext(tenant));

            var existing = await store.GetAsync(new CredentialKey(tenant, credential.Id), ct: TestContext.Current.CancellationToken);
            var updated = existing!.ChangeSecret(hasher.Hash("new"), DateTimeOffset.UtcNow);

            await store.SaveAsync(updated, expectedVersion: 0, ct: TestContext.Current.CancellationToken);
        }

        await using (var db3 = CreateDb(connection))
        {
            var store = new EfCorePasswordCredentialStore<UAuthCredentialDbContext>(db3, new TenantExecutionContext(tenant));

            var result = await store.GetAsync(new CredentialKey(tenant, credential.Id), ct: TestContext.Current.CancellationToken);

            Assert.True(hasher.Verify(result!.SecretHash, "new"));
            Assert.NotNull(result.UpdatedAt);
        }
    }
}
