using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.Credentials.Reference;
using AwesomeAssertions;

namespace CodeBeam.UltimateAuth.Tests.Unit.Credentials.Contracts;

public abstract class PasswordCredentialStoreContractTests
{
    protected abstract Task<IPasswordCredentialStoreTestDatabase>
        CreateDatabaseAsync();

    protected static PasswordCredential CreateCredential(
        TenantKey tenant,
        UserKey userKey,
        string discriminator)
    {
        return PasswordCredential.Create(
            id: Guid.NewGuid(),
            tenant: tenant,
            userKey: userKey,
            secretHash: CreatePasswordHash(discriminator),
            security: CredentialSecurityState.Active(),
            metadata: new CredentialMetadata(),
            now: Now);
    }

    protected static PasswordHash CreatePasswordHash(string discriminator)
    {
        return PasswordHash.Create(algorithm: "test", hash: $"hashed-password-{discriminator}");
    }

    protected static readonly TenantKey TenantA =
        TenantKey.FromExternal("tenant-a");

    protected static readonly TenantKey TenantB =
        TenantKey.FromExternal("tenant-b");

    protected static readonly DateTimeOffset Now =
        new(2026, 1, 15, 12, 0, 0, TimeSpan.Zero);

    // ============================================================
    // ADD / GET / EXISTS
    // ============================================================

    [Fact]
    public async Task AddAsync_PersistsCredential()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var user = UserKey.New();
        var credential = CreateCredential(TenantA, user, "credential-1");

        await store.AddAsync(credential, ct: TestContext.Current.CancellationToken);

        var key = new CredentialKey(
            credential.Tenant,
            credential.Id);

        var persisted = await store.GetAsync(key, ct: TestContext.Current.CancellationToken);

        persisted.Should().NotBeNull();
        persisted!.Id.Should().Be(credential.Id);
        persisted.Tenant.Should().Be(TenantA);
        persisted.UserKey.Should().Be(user);
        persisted.Version.Should().Be(0);
    }

    [Fact]
    public async Task ExistsAsync_WhenCredentialExists_ReturnsTrue()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var credential = CreateCredential(
            TenantA,
            UserKey.New(),
            "credential-1");

        await store.AddAsync(credential, ct: TestContext.Current.CancellationToken);

        var key = new CredentialKey(TenantA, credential.Id);

        (await store.ExistsAsync(key, ct: TestContext.Current.CancellationToken)).Should().BeTrue();
    }

    [Fact]
    public async Task ExistsAsync_WhenCredentialDoesNotExist_ReturnsFalse()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var credential = CreateCredential(
            TenantA,
            UserKey.New(),
            "missing");

        var key = new CredentialKey(TenantA, credential.Id);

        (await store.ExistsAsync(key, ct: TestContext.Current.CancellationToken)).Should().BeFalse();
    }

    [Fact]
    public async Task GetAsync_WhenCredentialDoesNotExist_ReturnsNull()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var credential = CreateCredential(
            TenantA,
            UserKey.New(),
            "missing");

        var result = await store.GetAsync(
            new CredentialKey(TenantA, credential.Id), ct: TestContext.Current.CancellationToken);

        result.Should().BeNull();
    }

    // ============================================================
    // UNIQUENESS
    // ============================================================

    [Fact]
    public async Task AddAsync_WhenUserAlreadyHasActivePasswordCredential_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var user = UserKey.New();

        var first = CreateCredential(
            TenantA, user, "first");

        var second = CreateCredential(
            TenantA, user, "second");

        await store.AddAsync(first, ct: TestContext.Current.CancellationToken);

        var act = () => store.AddAsync(second);

        await act.Should()
            .ThrowAsync<UAuthConflictException>();
    }

    [Fact]
    public async Task AddAsync_AfterSoftDeletingExistingCredential_AllowsReplacement()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var user = UserKey.New();

        var first = CreateCredential(
            TenantA, user, "first");

        await store.AddAsync(first, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new CredentialKey(TenantA, first.Id),
            first.Version,
            Now, ct: TestContext.Current.CancellationToken);

        var replacement = CreateCredential(
            TenantA, user, "replacement");

        var act = () => store.AddAsync(replacement);

        await act.Should().NotThrowAsync();

        var active = await store.GetByUserAsync(user, ct: TestContext.Current.CancellationToken);

        active.Should().ContainSingle();
        active.Single().Id.Should().Be(replacement.Id);
    }

    // ============================================================
    // SAVE / CONCURRENCY
    // ============================================================

    [Fact]
    public async Task SaveAsync_WhenExpectedVersionMatches_PersistsChanges()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var credential = CreateCredential(
            TenantA,
            UserKey.New(),
            "original");

        await store.AddAsync(credential, ct: TestContext.Current.CancellationToken);

        var changedAt = Now.AddMinutes(10);

        credential.ChangeSecret(
            CreatePasswordHash("changed"),
            changedAt);

        await store.SaveAsync(
            credential,
            expectedVersion: 0, ct: TestContext.Current.CancellationToken);

        var persisted = await store.GetAsync(
            new CredentialKey(TenantA, credential.Id), ct: TestContext.Current.CancellationToken);

        persisted.Should().NotBeNull();

        persisted!.SecretHash
            .Should().Be(credential.SecretHash);

        persisted.UpdatedAt
            .Should().Be(changedAt);

        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task SaveAsync_WhenCredentialDoesNotExist_ThrowsNotFound()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var credential = CreateCredential(
            TenantA,
            UserKey.New(),
            "missing");

        var act = () => store.SaveAsync(
            credential,
            expectedVersion: 0);

        await act.Should()
            .ThrowAsync<UAuthNotFoundException>();
    }

    [Fact]
    public async Task SaveAsync_WhenExpectedVersionIsStale_ThrowsConcurrency()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var ct = TestContext.Current.CancellationToken;

        var credential = CreateCredential(
            TenantA,
            UserKey.New(),
            "credential");

        await store.AddAsync(credential, ct);

        var expectedVersion = credential.Version;

        var firstHash = CreatePasswordHash("first-change");

        credential.ChangeSecret(
            firstHash,
            Now.AddMinutes(5));

        await store.SaveAsync(
            credential,
            expectedVersion,
            ct);

        var key = new CredentialKey(
            TenantA,
            credential.Id);

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().NotBeNull();
        persisted!.Version.Should().Be(expectedVersion + 1);
        persisted.SecretHash.Should().Be(firstHash);

        credential.ChangeSecret(
            CreatePasswordHash("second-change"),
            Now.AddMinutes(10));

        var act = () => store.SaveAsync(
            credential,
            expectedVersion,
            ct);

        await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();

        var unchanged = await store.GetAsync(key, ct);

        unchanged.Should().NotBeNull();
        unchanged!.Version.Should().Be(expectedVersion + 1);
        unchanged.SecretHash.Should().Be(firstHash);
        unchanged.UpdatedAt.Should().Be(Now.AddMinutes(5));
    }

    // ============================================================
    // REVOKE
    // ============================================================

    [Fact]
    public async Task RevokeAsync_RevokesCredential()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var credential = CreateCredential(
            TenantA,
            UserKey.New(),
            "credential");

        await store.AddAsync(credential, ct: TestContext.Current.CancellationToken);

        var revokedAt = Now.AddMinutes(10);

        await store.RevokeAsync(
            new CredentialKey(TenantA, credential.Id),
            credential.Version, revokedAt,
            ct: TestContext.Current.CancellationToken);

        var persisted = await store.GetAsync(
            new CredentialKey(TenantA, credential.Id), ct: TestContext.Current.CancellationToken);

        persisted.Should().NotBeNull();
        persisted!.Security.RevokedAt.Should().Be(revokedAt);
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task RevokeAsync_WhenCredentialDoesNotExist_ThrowsNotFound()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var credential = CreateCredential(
            TenantA,
            UserKey.New(),
            "missing");

        var act = () => store.RevokeAsync(
            new CredentialKey(TenantA, credential.Id),
            0,
            Now
            );

        await act.Should()
            .ThrowAsync<UAuthNotFoundException>();
    }

    [Fact]
    public async Task RevokeAsync_WhenExpectedVersionIsStale_ThrowsConcurrency()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var credential = CreateCredential(
            TenantA,
            UserKey.New(),
            "credential");

        await store.AddAsync(credential, ct: TestContext.Current.CancellationToken);

        await store.RevokeAsync(
            new CredentialKey(TenantA, credential.Id),
            0,
            Now,
            ct: TestContext.Current.CancellationToken);

        var act = () => store.RevokeAsync(
            new CredentialKey(TenantA, credential.Id),
            0,
            Now.AddMinutes(1));

        await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();
    }

    // ============================================================
    // DELETE
    // ============================================================

    [Fact]
    public async Task DeleteAsync_SoftDelete_HidesCredentialFromGetByUser()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var user = UserKey.New();
        var credential = CreateCredential(
            TenantA, user, "credential");

        await store.AddAsync(credential, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new CredentialKey(TenantA, credential.Id),
            credential.Version,
            Now, ct: TestContext.Current.CancellationToken);

        var credentials = await store.GetByUserAsync(user, ct: TestContext.Current.CancellationToken);

        credentials.Should().BeEmpty();
    }

    [Fact]
    public async Task DeleteAsync_SoftDelete_PreservesCredentialRecord()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var credential = CreateCredential(
            TenantA,
            UserKey.New(),
            "credential");

        await store.AddAsync(credential, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new CredentialKey(TenantA, credential.Id),
            0,
            Now, ct: TestContext.Current.CancellationToken);

        var persisted = await store.GetAsync(
            new CredentialKey(TenantA, credential.Id), ct: TestContext.Current.CancellationToken);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeTrue();
        persisted.DeletedAt.Should().Be(Now);
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task DeleteAsync_WhenExpectedVersionIsStale_ThrowsConcurrency()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var credential = CreateCredential(
            TenantA,
            UserKey.New(),
            "credential");

        await store.AddAsync(credential, ct: TestContext.Current.CancellationToken);

        await store.RevokeAsync(
            new CredentialKey(TenantA, credential.Id),
            0,
            Now,
            ct: TestContext.Current.CancellationToken);

        var act = () => store.DeleteAsync(
            new CredentialKey(TenantA, credential.Id),
            expectedVersion: 0,
            Now.AddMinutes(1));

        await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();
    }

    // ============================================================
    // GET BY USER
    // ============================================================

    [Fact]
    public async Task GetByUserAsync_ReturnsOnlyActiveNonDeletedCredentialsForUser()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var userA = UserKey.New();
        var userB = UserKey.New();

        var credentialA = CreateCredential(
            TenantA, userA, "a");

        var credentialB = CreateCredential(
            TenantA, userB, "b");

        await store.AddAsync(credentialA, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(credentialB, ct: TestContext.Current.CancellationToken);

        var result = await store.GetByUserAsync(userA, ct: TestContext.Current.CancellationToken);

        result.Should().ContainSingle();
        result.Single().Id.Should().Be(credentialA.Id);
    }

    // ============================================================
    // TENANT ISOLATION
    // ============================================================

    [Fact]
    public async Task GetByUserAsync_IsTenantIsolated()
    {
        await using var db = await CreateDatabaseAsync();

        var storeA = db.CreateStore(TenantA);
        var storeB = db.CreateStore(TenantB);

        var user = UserKey.New();

        var credentialA = CreateCredential(
            TenantA, user, "a");

        var credentialB = CreateCredential(
            TenantB, user, "b");

        await storeA.AddAsync(credentialA, ct: TestContext.Current.CancellationToken);
        await storeB.AddAsync(credentialB, ct: TestContext.Current.CancellationToken);

        var fromA = await storeA.GetByUserAsync(user, ct: TestContext.Current.CancellationToken);
        var fromB = await storeB.GetByUserAsync(user, ct: TestContext.Current.CancellationToken);

        fromA.Should().ContainSingle();
        fromA.Single().Id.Should().Be(credentialA.Id);

        fromB.Should().ContainSingle();
        fromB.Single().Id.Should().Be(credentialB.Id);
    }

    [Fact]
    public async Task AddAsync_WhenCredentialBelongsToDifferentTenant_IsRejected()
    {
        await using var db = await CreateDatabaseAsync();

        var store = db.CreateStore(TenantA);

        var credential = CreateCredential(
            TenantB,
            UserKey.New(),
            "cross-tenant");

        var act = () => store.AddAsync(credential);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should().Be("tenant_mismatch");
    }

    // ============================================================
    // CANCELLATION
    // ============================================================

    [Fact]
    public async Task GetByUserAsync_WhenCancelled_Throws()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var act = () => store.GetByUserAsync(
            UserKey.New(),
            cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RestoreAsync_PreservesCredentialAndSecurityState(bool revoke)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var credential = CreateCredential(
            TenantA, UserKey.New(), "original");

        var key = new CredentialKey(TenantA, credential.Id);

        await store.AddAsync(credential, ct);

        if (revoke)
        {
            await store.RevokeAsync(
                key, 0, Now.AddMinutes(10), ct);
        }

        var original = await store.GetAsync(key, ct);

        original.Should().NotBeNull();

        var version = original!.Version;
        var deletedAt = Now.AddHours(1);
        var restoredAt = Now.AddHours(2);

        await store.DeleteAsync(
            key, version, deletedAt, ct);

        var deleted = await store.GetAsync(key, ct);

        deleted.Should().NotBeNull();
        deleted!.IsDeleted.Should().BeTrue();
        deleted.IsRevoked.Should().Be(revoke);
        deleted.DeletedAt.Should().Be(deletedAt);
        deleted.SecretHash.Should().Be(original.SecretHash);
        deleted.Security.Should().BeEquivalentTo(original.Security);
        deleted.Version.Should().Be(version + 1);

        (await store.GetByUserAsync(credential.UserKey, ct))
            .Should().BeEmpty();

        await store.RestoreAsync(
            key, version + 1, restoredAt, ct);

        var restored = await store.GetAsync(key, ct);

        restored.Should().NotBeNull();
        restored!.Id.Should().Be(original.Id);
        restored.Tenant.Should().Be(original.Tenant);
        restored.UserKey.Should().Be(original.UserKey);
        restored.SecretHash.Should().Be(original.SecretHash);
        restored.Security.Should().BeEquivalentTo(original.Security);
        restored.Metadata.Should().BeEquivalentTo(original.Metadata);
        restored.IsRevoked.Should().Be(revoke);
        restored.IsDeleted.Should().BeFalse();
        restored.DeletedAt.Should().BeNull();
        restored.CreatedAt.Should().Be(original.CreatedAt);
        restored.UpdatedAt.Should().Be(restoredAt);
        restored.Version.Should().Be(version + 2);

        var credentials = await store.GetByUserAsync(
            credential.UserKey, ct);

        credentials.Should().ContainSingle();
        credentials.Single().Id.Should().Be(credential.Id);
        credentials.Single().IsRevoked.Should().Be(revoke);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RestoreAsync_WhenAnotherNonDeletedCredentialExists_ThrowsConflict(bool revokeReplacement)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var user = UserKey.New();

        var original = CreateCredential(
            TenantA, user, "original");

        var replacement = CreateCredential(
            TenantA, user, "replacement");

        var originalKey = new CredentialKey(
            TenantA, original.Id);

        var replacementKey = new CredentialKey(
            TenantA, replacement.Id);

        await store.AddAsync(original, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(
            originalKey, 0, deletedAt, ct);

        await store.AddAsync(replacement, ct);

        if (revokeReplacement)
        {
            await store.RevokeAsync(
                replacementKey, 0, Now.AddHours(2), ct);
        }

        var act = () => store.RestoreAsync(
            originalKey, 1, Now.AddHours(3), ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should()
            .Be("password_credential_exists");

        var persistedOriginal = await store.GetAsync(
            originalKey, ct);

        persistedOriginal.Should().NotBeNull();
        persistedOriginal!.IsDeleted.Should().BeTrue();
        persistedOriginal.DeletedAt.Should().Be(deletedAt);
        persistedOriginal.SecretHash.Should().Be(original.SecretHash);
        persistedOriginal.Version.Should().Be(1);

        var persistedReplacement = await store.GetAsync(
            replacementKey, ct);

        persistedReplacement.Should().NotBeNull();
        persistedReplacement!.IsDeleted.Should().BeFalse();
        persistedReplacement.IsRevoked.Should().Be(revokeReplacement);
        persistedReplacement.SecretHash.Should().Be(replacement.SecretHash);
        persistedReplacement.Version.Should().Be(
            revokeReplacement ? 1 : 0);

        var credentials = await store.GetByUserAsync(user, ct);

        credentials.Should().ContainSingle();
        credentials.Single().Id.Should().Be(replacement.Id);
    }

    [Fact]
    public async Task RestoreAsync_WhenReplacementIsDeleted_Succeeds()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var user = UserKey.New();

        var original = CreateCredential(
            TenantA, user, "original");

        var replacement = CreateCredential(
            TenantA, user, "replacement");

        var originalKey = new CredentialKey(
            TenantA, original.Id);

        var replacementKey = new CredentialKey(
            TenantA, replacement.Id);

        await store.AddAsync(original, ct);

        await store.DeleteAsync(
            originalKey, 0, Now.AddHours(1), ct);

        await store.AddAsync(replacement, ct);

        await store.DeleteAsync(
            replacementKey, 0, Now.AddHours(2), ct);

        await store.RestoreAsync(
            originalKey, 1, Now.AddHours(3), ct);

        var restored = await store.GetAsync(originalKey, ct);
        var deleted = await store.GetAsync(replacementKey, ct);

        restored.Should().NotBeNull();
        restored!.IsDeleted.Should().BeFalse();
        restored.IsRevoked.Should().BeFalse();
        restored.SecretHash.Should().Be(original.SecretHash);
        restored.Version.Should().Be(2);

        deleted.Should().NotBeNull();
        deleted!.IsDeleted.Should().BeTrue();
        deleted.SecretHash.Should().Be(replacement.SecretHash);
        deleted.Version.Should().Be(1);

        var credentials = await store.GetByUserAsync(user, ct);

        credentials.Should().ContainSingle();
        credentials.Single().Id.Should().Be(original.Id);
    }

    [Fact]
    public async Task RestoreAsync_WhenCredentialExpired_RemainsExpired()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var credential = CreateCredential(
            TenantA, UserKey.New(), "original");

        var expiresAt = Now.AddHours(2);

        credential.SetExpiry(expiresAt, Now);

        var key = new CredentialKey(TenantA, credential.Id);

        await store.AddAsync(credential, ct);

        await store.DeleteAsync(
            key, 0, Now.AddHours(1), ct);

        var restoredAt = Now.AddHours(3);

        await store.RestoreAsync(
            key, 1, restoredAt, ct);

        var restored = await store.GetAsync(key, ct);

        restored.Should().NotBeNull();
        restored!.IsDeleted.Should().BeFalse();
        restored.IsRevoked.Should().BeFalse();
        restored.IsExpired(restoredAt).Should().BeTrue();
        restored.Security.ExpiresAt.Should().Be(expiresAt);
        restored.Security.Should().BeEquivalentTo(credential.Security);
        restored.SecretHash.Should().Be(credential.SecretHash);
        restored.Version.Should().Be(2);
    }

    [Fact]
    public async Task RevokeAsync_WhenCredentialIsDeleted_PreservesDeletionAndPreventsReactivation()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var credential = CreateCredential(
            TenantA, UserKey.New(), "original");

        var key = new CredentialKey(TenantA, credential.Id);

        await store.AddAsync(credential, ct);

        var deletedAt = Now.AddHours(1);
        var revokedAt = Now.AddHours(2);
        var restoredAt = Now.AddHours(3);

        await store.DeleteAsync(key, 0, deletedAt, ct);

        await store.RevokeAsync(key, 1, revokedAt, ct);

        var revoked = await store.GetAsync(key, ct);

        revoked.Should().NotBeNull();
        revoked!.IsDeleted.Should().BeTrue();
        revoked.IsRevoked.Should().BeTrue();
        revoked.DeletedAt.Should().Be(deletedAt);
        revoked.Security.RevokedAt.Should().Be(revokedAt);
        revoked.Security.SecurityStamp.Should()
            .NotBe(credential.Security.SecurityStamp);

        revoked.SecretHash.Should().Be(credential.SecretHash);
        revoked.UpdatedAt.Should().Be(revokedAt);
        revoked.Version.Should().Be(2);

        await store.RestoreAsync(key, 2, restoredAt, ct);

        var restored = await store.GetAsync(key, ct);

        restored.Should().NotBeNull();
        restored!.IsDeleted.Should().BeFalse();
        restored.DeletedAt.Should().BeNull();
        restored.IsRevoked.Should().BeTrue();
        restored.Security.RevokedAt.Should().Be(revokedAt);
        restored.Security.Should().BeEquivalentTo(revoked.Security);
        restored.UpdatedAt.Should().Be(restoredAt);
        restored.Version.Should().Be(3);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PurgeAsync_RemovesDeletedCredentialPermanently(bool revoke)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var credential = CreateCredential(
            TenantA, UserKey.New(), "original");

        var key = new CredentialKey(TenantA, credential.Id);

        await store.AddAsync(credential, ct);

        if (revoke)
        {
            await store.RevokeAsync(
                key, 0, Now.AddMinutes(10), ct);
        }

        var version = revoke ? 1 : 0;
        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(
            key, version, deletedAt, ct);

        (await store.ExistsAsync(key, ct))
            .Should().BeTrue();

        await store.PurgeAsync(
            key, version + 1, deletedAt, ct);

        (await store.GetAsync(key, ct))
            .Should().BeNull();

        (await store.ExistsAsync(key, ct))
            .Should().BeFalse();

        (await store.GetByUserAsync(credential.UserKey, ct))
            .Should().BeEmpty();

        var act = () => store.RestoreAsync(key, version + 1, Now.AddHours(2), ct);

        await act.Should().ThrowAsync<UAuthNotFoundException>();
    }

    [Theory]
    [InlineData(false, false, "entity_not_deleted")]
    [InlineData(false, true, "entity_not_deleted")]
    [InlineData(true, false, "purge_minimum_deletion_age_not_met")]
    [InlineData(true, true, "purge_minimum_deletion_age_not_met")]
    public async Task PurgeAsync_WhenLifecycleRequirementsAreNotMet_ThrowsConflict(bool softDelete, bool revoke, string expectedCode)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var credential = CreateCredential(
            TenantA, UserKey.New(), "original");

        var key = new CredentialKey(TenantA, credential.Id);

        await store.AddAsync(credential, ct);

        var version = 0L;

        if (revoke)
        {
            await store.RevokeAsync(
                key, version, Now.AddMinutes(10), ct);

            version++;
        }

        var deletedAt = Now.AddHours(1);

        if (softDelete)
        {
            await store.DeleteAsync(
                key, version, deletedAt, ct);

            version++;
        }

        var original = await store.GetAsync(key, ct);

        var act = () => store.PurgeAsync(
            key,
            version,
            deletedAt.AddTicks(-1),
            ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should().Be(expectedCode);

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().BeEquivalentTo(original);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenVersionIsStale_ThrowsConcurrency(bool purge)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var credential = CreateCredential(
            TenantA, UserKey.New(), "original");

        var key = new CredentialKey(TenantA, credential.Id);

        await store.AddAsync(credential, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(key, 0, deletedAt, ct);

        var original = await store.GetAsync(key, ct);

        Func<Task> act = () => purge
            ? store.PurgeAsync(key, 0, deletedAt, ct)
            : store.RestoreAsync(key, 0, Now.AddHours(2), ct);

        await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().BeEquivalentTo(original);
    }

    [Fact]
    public async Task DeleteRestoreAndRevoke_WhenRepeated_PreserveState()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var credential = CreateCredential(
            TenantA, UserKey.New(), "original");

        var key = new CredentialKey(TenantA, credential.Id);

        await store.AddAsync(credential, ct);

        // Revoke

        var revokedAt = Now.AddHours(1);

        await store.RevokeAsync(key, 0, revokedAt, ct);

        var revoked = await store.GetAsync(key, ct);

        await store.RevokeAsync(
            key, 1, Now.AddHours(2), ct);

        var revokedAgain = await store.GetAsync(key, ct);

        revokedAgain.Should().BeEquivalentTo(revoked);
        revokedAgain!.Version.Should().Be(1);
        revokedAgain.Security.RevokedAt.Should().Be(revokedAt);

        // Delete

        var deletedAt = Now.AddHours(3);

        await store.DeleteAsync(key, 1, deletedAt, ct);

        var deleted = await store.GetAsync(key, ct);

        await store.DeleteAsync(
            key, 2, Now.AddHours(4), ct);

        var deletedAgain = await store.GetAsync(key, ct);

        deletedAgain.Should().BeEquivalentTo(deleted);
        deletedAgain!.Version.Should().Be(2);
        deletedAgain.DeletedAt.Should().Be(deletedAt);

        // Restore

        var restoredAt = Now.AddHours(5);

        await store.RestoreAsync(key, 2, restoredAt, ct);

        var restored = await store.GetAsync(key, ct);

        await store.RestoreAsync(
            key, 3, Now.AddHours(6), ct);

        var restoredAgain = await store.GetAsync(key, ct);

        restoredAgain.Should().BeEquivalentTo(restored);
        restoredAgain!.Version.Should().Be(3);
        restoredAgain.UpdatedAt.Should().Be(restoredAt);
        restoredAgain.IsDeleted.Should().BeFalse();
        restoredAgain.IsRevoked.Should().BeTrue();
        restoredAgain.Security.Should().BeEquivalentTo(revoked!.Security);
    }

    [Fact]
    public async Task AddAsync_WhenEntityIsDeleted_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var credential = CreateCredential(
            TenantA, UserKey.New(), "original");

        var key = new CredentialKey(TenantA, credential.Id);

        credential.MarkDeleted(Now.AddHours(1));

        var act = () => store.AddAsync(credential, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should()
            .Be("cannot_add_deleted_entity");

        (await store.GetAsync(key, ct))
            .Should().BeNull();
    }

    [Theory]
    [InlineData("delete", "invalid_lifecycle_transition")]
    [InlineData("restore", "cannot_update_deleted_entity")]
    [InlineData("revoke", "invalid_revocation_transition")]
    public async Task SaveAsync_WhenLifecycleInvariantIsViolated_ThrowsConflict(
    string operation,
    string expectedCode)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var credential = CreateCredential(
            TenantA, UserKey.New(), "original");

        var key = new CredentialKey(TenantA, credential.Id);

        await store.AddAsync(credential, ct);

        if (operation == "restore")
        {
            await store.DeleteAsync(
                key, 0, Now.AddHours(1), ct);
        }

        var entity = await store.GetAsync(key, ct);

        entity.Should().NotBeNull();

        var original = entity!.Snapshot();
        var changedAt = Now.AddHours(2);

        switch (operation)
        {
            case "delete":
                entity.MarkDeleted(changedAt);
                break;

            case "restore":
                entity.Restore(changedAt);
                break;

            case "revoke":
                entity.Revoke(changedAt);
                break;

            default:
                throw new ArgumentOutOfRangeException(
                    nameof(operation));
        }

        var act = () => store.SaveAsync(
            entity, original.Version, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should().Be(expectedCode);

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().BeEquivalentTo(original);
    }

    [Fact]
    public async Task SaveAsync_WhenSnapshotPredatesRevocation_RejectsRevocationBypass()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var credential = CreateCredential(
            TenantA, UserKey.New(), "original");

        var key = new CredentialKey(TenantA, credential.Id);

        await store.AddAsync(credential, ct);

        var snapshot = await store.GetAsync(key, ct);

        snapshot.Should().NotBeNull();

        var revokedAt = Now.AddHours(1);

        await store.RevokeAsync(key, 0, revokedAt, ct);

        var revoked = await store.GetAsync(key, ct);

        snapshot!.ChangeSecret(
            CreatePasswordHash("unauthorized-change"),
            Now.AddHours(2));

        var act = () => store.SaveAsync(
            snapshot,
            expectedVersion: 1,
            ct: ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should()
            .Be("invalid_revocation_transition");

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().BeEquivalentTo(revoked);
        persisted!.IsRevoked.Should().BeTrue();
        persisted.Security.RevokedAt.Should().Be(revokedAt);
        persisted.SecretHash.Should().Be(credential.SecretHash);
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task SaveAsync_WhenCredentialIsDeleted_RejectsSecretChanges()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var credential = CreateCredential(
            TenantA, UserKey.New(), "original");

        var key = new CredentialKey(TenantA, credential.Id);

        await store.AddAsync(credential, ct);

        var snapshot = await store.GetAsync(key, ct);

        snapshot.Should().NotBeNull();

        await store.DeleteAsync(
            key, 0, Now.AddHours(1), ct);

        var deleted = await store.GetAsync(key, ct);

        snapshot!.ChangeSecret(
            CreatePasswordHash("unauthorized-change"),
            Now.AddHours(2));

        var act = () => store.SaveAsync(
            snapshot,
            expectedVersion: 1,
            ct: ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should()
            .Be("cannot_update_deleted_entity");

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().BeEquivalentTo(deleted);
    }

    [Theory]
    [InlineData("delete")]
    [InlineData("restore")]
    [InlineData("purge")]
    [InlineData("revoke")]
    public async Task LifecycleOperation_WhenTenantDoesNotMatch_ThrowsConflict(
    string operation)
    {
        await using var db = await CreateDatabaseAsync();

        var storeA = db.CreateStore(TenantA);
        var storeB = db.CreateStore(TenantB);

        var ct = TestContext.Current.CancellationToken;

        var credential = CreateCredential(
            TenantB, UserKey.New(), "original");

        var key = new CredentialKey(TenantB, credential.Id);

        await storeB.AddAsync(credential, ct);

        var deletedAt = Now.AddHours(1);

        await storeB.DeleteAsync(key, 0, deletedAt, ct);

        var original = await storeB.GetAsync(key, ct);

        Func<Task> act = operation switch
        {
            "delete" => () => storeA.DeleteAsync(
                key, 1, Now.AddHours(2), ct),

            "restore" => () => storeA.RestoreAsync(
                key, 1, Now.AddHours(2), ct),

            "purge" => () => storeA.PurgeAsync(
                key, 1, deletedAt, ct),

            "revoke" => () => storeA.RevokeAsync(
                key, 1, Now.AddHours(2), ct),

            _ => throw new ArgumentOutOfRangeException(
                nameof(operation))
        };

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should().Be("tenant_mismatch");

        var persisted = await storeB.GetAsync(key, ct);

        persisted.Should().BeEquivalentTo(original);
    }

    [Theory]
    [InlineData("restore")]
    [InlineData("purge")]
    [InlineData("revoke")]
    public async Task LifecycleOperation_WhenCancelled_DoesNotModifyCredential(string operation)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var credential = CreateCredential(
            TenantA, UserKey.New(), "original");

        var key = new CredentialKey(TenantA, credential.Id);

        await store.AddAsync(credential, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(key, 0, deletedAt, ct);

        var original = await store.GetAsync(key, ct);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Func<Task> act = operation switch
        {
            "restore" => () => store.RestoreAsync(
                key, 1, Now.AddHours(2), cts.Token),

            "purge" => () => store.PurgeAsync(
                key, 1, deletedAt, cts.Token),

            "revoke" => () => store.RevokeAsync(
                key, 1, Now.AddHours(2), cts.Token),

            _ => throw new ArgumentOutOfRangeException(
                nameof(operation))
        };

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().BeEquivalentTo(original);
    }

    [Fact]
    public async Task PurgeByUserAsync_RemovesAllOwnedCredentialsAndPreservesOtherScopes()
    {
        await using var db = await CreateDatabaseAsync();

        var storeA = db.CreateStore(TenantA);
        var storeB = db.CreateStore(TenantB);

        var ct = TestContext.Current.CancellationToken;

        var user = UserKey.New();

        var deleted = CreateCredential(
            TenantA, user, "deleted");

        var revokedAndDeleted = CreateCredential(
            TenantA, user, "revoked-deleted");

        var active = CreateCredential(
            TenantA, user, "active");

        var otherUser = CreateCredential(
            TenantA, UserKey.New(), "other-user");

        var otherTenant = CreateCredential(
            TenantB, user, "other-tenant");

        var deletedKey = new CredentialKey(
            TenantA, deleted.Id);

        var revokedKey = new CredentialKey(
            TenantA, revokedAndDeleted.Id);

        var activeKey = new CredentialKey(
            TenantA, active.Id);

        await storeA.AddAsync(deleted, ct);

        await storeA.DeleteAsync(
            deletedKey, 0, Now.AddHours(1), ct);

        await storeA.AddAsync(revokedAndDeleted, ct);

        await storeA.RevokeAsync(
            revokedKey, 0, Now.AddHours(2), ct);

        await storeA.DeleteAsync(
            revokedKey, 1, Now.AddHours(3), ct);

        await storeA.AddAsync(active, ct);
        await storeA.AddAsync(otherUser, ct);
        await storeB.AddAsync(otherTenant, ct);

        await storeA.PurgeByUserAsync(user, ct);

        foreach (var key in new[]
        {
        deletedKey,
        revokedKey,
        activeKey
    })
        {
            (await storeA.GetAsync(key, ct))
                .Should().BeNull();

            (await storeA.ExistsAsync(key, ct))
                .Should().BeFalse();
        }

        (await storeA.GetByUserAsync(user, ct))
            .Should().BeEmpty();

        var unaffectedUser = await storeA.GetAsync(
            new CredentialKey(TenantA, otherUser.Id),
            ct);

        var unaffectedTenant = await storeB.GetAsync(
            new CredentialKey(TenantB, otherTenant.Id),
            ct);

        unaffectedUser.Should().BeEquivalentTo(otherUser);
        unaffectedTenant.Should().BeEquivalentTo(otherTenant);
    }

    [Theory]
    [InlineData("change_secret")]
    [InlineData("set_expiry")]
    public void DeletedCredential_RejectsMutations(string operation)
    {
        var credential = CreateCredential(
            TenantA, UserKey.New(), "original");

        credential.MarkDeleted(Now.AddHours(1));

        var original = credential.Snapshot();
        var changedAt = Now.AddHours(2);

        Action act = operation switch
        {
            "change_secret" => () => credential.ChangeSecret(
                CreatePasswordHash("changed"),
                changedAt),

            "set_expiry" => () => credential.SetExpiry(
                Now.AddDays(1),
                changedAt),

            _ => throw new ArgumentOutOfRangeException(
                nameof(operation))
        };

        var exception = act.Should()
            .Throw<UAuthConflictException>();

        exception.Which.Code.Should().Be("credential_deleted");

        credential.Should().BeEquivalentTo(original);
    }
}
