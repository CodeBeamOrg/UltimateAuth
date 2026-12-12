using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.Reference;
using AwesomeAssertions;

namespace CodeBeam.UltimateAuth.Tests.Unit.Users.Contracts;

public abstract class UserIdentifierStoreContractTests
{
    protected abstract Task<IUserIdentifierStoreTestDatabase> CreateDatabaseAsync();

    protected static readonly TenantKey TenantA = TenantKey.FromExternal("tenant-a");
    protected static readonly TenantKey TenantB = TenantKey.FromExternal("tenant-b");

    protected static readonly DateTimeOffset Now = new(2026, 1, 15, 12, 0, 0, TimeSpan.Zero);

    protected static UserIdentifier CreateIdentifier(
        TenantKey tenant,
        UserKey? userKey = null,
        UserIdentifierType type = UserIdentifierType.Email,
        string value = "user@example.com",
        string normalizedValue = "USER@EXAMPLE.COM",
        bool isPrimary = false,
        DateTimeOffset? createdAt = null)
    {
        return UserIdentifier.Create(
            id: null,
            tenant: tenant,
            userKey: userKey ?? UserKey.New(),
            type: type,
            value: value,
            normalizedValue: normalizedValue,
            now: createdAt ?? Now,
            isPrimary: isPrimary);
    }

    // ============================================================
    // ADD / GET / EXISTS
    // ============================================================

    [Fact]
    public async Task AddAsync_PersistsIdentifier()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var identifier = CreateIdentifier(
            TenantA,
            isPrimary: true);

        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        var persisted = await store.GetByIdAsync(identifier.Id, ct: TestContext.Current.CancellationToken);

        persisted.Should().NotBeNull();
        persisted!.Id.Should().Be(identifier.Id);
        persisted.Tenant.Should().Be(TenantA);
        persisted.UserKey.Should().Be(identifier.UserKey);
        persisted.Type.Should().Be(identifier.Type);
        persisted.Value.Should().Be(identifier.Value);
        persisted.NormalizedValue.Should().Be(identifier.NormalizedValue);
        persisted.IsPrimary.Should().BeTrue();
        persisted.CreatedAt.Should().Be(Now);
        persisted.Version.Should().Be(0);
    }

    [Fact]
    public async Task GetByIdAsync_WhenMissing_ReturnsNull()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var result = await store.GetByIdAsync(Guid.NewGuid(), ct: TestContext.Current.CancellationToken);

        result.Should().BeNull();
    }

    [Fact]
    public async Task GetAsync_ByTypeAndNormalizedValue_ReturnsIdentifier()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var identifier = CreateIdentifier(TenantA);

        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        var result = await store.GetAsync(
            UserIdentifierType.Email,
            "USER@EXAMPLE.COM", ct: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.Id.Should().Be(identifier.Id);
    }

    [Fact]
    public async Task GetAsync_ByTypeAndNormalizedValue_ExcludesDeleted()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var identifier = CreateIdentifier(TenantA);

        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            identifier.Id,
            expectedVersion: 0,
            Now.AddHours(1), ct: TestContext.Current.CancellationToken);

        var result = await store.GetAsync(
            identifier.Type,
            identifier.NormalizedValue, ct: TestContext.Current.CancellationToken);

        result.Should().BeNull();
    }

    [Fact]
    public async Task GetByUserAsync_ReturnsOnlyActiveIdentifiersForUser()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var userA = UserKey.New();
        var userB = UserKey.New();

        var first = CreateIdentifier(
            TenantA,
            userA,
            value: "a@example.com",
            normalizedValue: "A@EXAMPLE.COM");

        var second = CreateIdentifier(
            TenantA,
            userA,
            type: UserIdentifierType.Username,
            value: "alice",
            normalizedValue: "ALICE");

        var otherUser = CreateIdentifier(
            TenantA,
            userB,
            value: "b@example.com",
            normalizedValue: "B@EXAMPLE.COM");

        await store.AddAsync(first, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(second, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(otherUser, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            second.Id,
            0,
            Now.AddHours(1), ct: TestContext.Current.CancellationToken);

        var result = await store.GetByUserAsync(userA, ct: TestContext.Current.CancellationToken);

        result.Should().ContainSingle();
        result.Single().Id.Should().Be(first.Id);
    }

    // ============================================================
    // SAVE
    // ============================================================

    [Fact]
    public async Task SaveAsync_PersistsChangesAndIncrementsVersion()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var identifier = CreateIdentifier(TenantA);

        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        var changedAt = Now.AddMinutes(10);

        identifier.ChangeValue(
            "changed@example.com",
            "CHANGED@EXAMPLE.COM",
            changedAt);

        await store.SaveAsync(
            identifier,
            expectedVersion: 0, ct: TestContext.Current.CancellationToken);

        var persisted = await store.GetByIdAsync(identifier.Id, ct: TestContext.Current.CancellationToken);

        persisted.Should().NotBeNull();
        persisted!.Value.Should().Be("changed@example.com");
        persisted.NormalizedValue.Should().Be("CHANGED@EXAMPLE.COM");
        persisted.UpdatedAt.Should().Be(changedAt);
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task SaveAsync_WhenMissing_ThrowsNotFound()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var identifier = CreateIdentifier(TenantA);

        var act = () => store.SaveAsync(identifier, 0);

        await act.Should()
            .ThrowAsync<UAuthNotFoundException>();
    }

    [Fact]
    public async Task SaveAsync_WhenVersionIsStale_ThrowsConcurrency()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var identifier = CreateIdentifier(TenantA);

        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        identifier.MarkVerified(Now.AddMinutes(1));
        await store.SaveAsync(identifier, 0, ct: TestContext.Current.CancellationToken);

        var act = () => store.SaveAsync(
            identifier,
            expectedVersion: 0);

        await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();
    }

    // ============================================================
    // PRIMARY
    // ============================================================

    [Fact]
    public async Task AddAsync_PrimaryIdentifier_WhenPrimaryAlreadyExists_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var user = UserKey.New();

        var first = CreateIdentifier(
            TenantA,
            user,
            value: "first@example.com",
            normalizedValue: "FIRST@EXAMPLE.COM",
            isPrimary: true);

        var second = CreateIdentifier(
            TenantA,
            user,
            value: "second@example.com",
            normalizedValue: "SECOND@EXAMPLE.COM",
            isPrimary: true);

        await store.AddAsync(first, ct);

        var act = () => store.AddAsync(second, ct);

        await act.Should()
            .ThrowAsync<UAuthIdentifierConflictException>()
            .WithMessage("identifier_primary_conflict");

        var persistedFirst = await store.GetByIdAsync(first.Id, ct);
        var persistedSecond = await store.GetByIdAsync(second.Id, ct);

        persistedFirst.Should().NotBeNull();
        persistedFirst!.IsPrimary.Should().BeTrue();
        persistedFirst.IsDeleted.Should().BeFalse();
        persistedFirst.Version.Should().Be(0);

        persistedSecond.Should().BeNull();

        var identifiers = await store.GetByUserAsync(user, ct);

        identifiers.Should().ContainSingle();
    }

    [Fact]
    public async Task AddAsync_PrimaryIdentifier_DoesNotUnsetPrimaryOfDifferentType()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var user = UserKey.New();

        var email = CreateIdentifier(
            TenantA,
            user,
            UserIdentifierType.Email,
            "a@example.com",
            "A@EXAMPLE.COM",
            isPrimary: true);

        var username = CreateIdentifier(
            TenantA,
            user,
            UserIdentifierType.Username,
            "alice",
            "ALICE",
            isPrimary: true);

        await store.AddAsync(email, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(username, ct: TestContext.Current.CancellationToken);

        (await store.GetByIdAsync(email.Id, ct: TestContext.Current.CancellationToken))!
            .IsPrimary.Should().BeTrue();

        (await store.GetByIdAsync(username.Id, ct: TestContext.Current.CancellationToken))!
            .IsPrimary.Should().BeTrue();
    }

    [Fact]
    public async Task SaveAsync_SetPrimary_WhenPrimaryAlreadyExists_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var user = UserKey.New();

        var first = CreateIdentifier(
            TenantA,
            user,
            value: "first@example.com",
            normalizedValue: "FIRST@EXAMPLE.COM",
            isPrimary: true);

        var second = CreateIdentifier(
            TenantA,
            user,
            value: "second@example.com",
            normalizedValue: "SECOND@EXAMPLE.COM");

        await store.AddAsync(first, ct);
        await store.AddAsync(second, ct);

        second.SetPrimary(Now.AddMinutes(1));

        var act = () => store.SaveAsync(
            second,
            expectedVersion: 0,
            ct: ct);

        await act.Should()
            .ThrowAsync<UAuthIdentifierConflictException>()
            .WithMessage("identifier_primary_conflict");

        var persistedFirst = await store.GetByIdAsync(first.Id, ct);
        var persistedSecond = await store.GetByIdAsync(second.Id, ct);

        persistedFirst.Should().NotBeNull();
        persistedFirst!.IsPrimary.Should().BeTrue();
        persistedFirst.Version.Should().Be(0);

        persistedSecond.Should().NotBeNull();
        persistedSecond!.IsPrimary.Should().BeFalse();
        persistedSecond.Version.Should().Be(0);

        var identifiers = await store.GetByUserAsync(user, ct);

        identifiers.Should().HaveCount(2);

        identifiers.Should().ContainSingle(
            x => x.IsPrimary && !x.IsDeleted);
    }

    // ============================================================
    // DELETE
    // ============================================================

    [Fact]
    public async Task DeleteAsync_PreservesRecordAndPrimaryState()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var identifier = CreateIdentifier(
            TenantA,
            isPrimary: true);

        await store.AddAsync(identifier, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(
            identifier.Id,
            expectedVersion: 0,
            deletedAt,
            ct);

        var persisted = await store.GetByIdAsync(
            identifier.Id,
            ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeTrue();
        persisted.DeletedAt.Should().Be(deletedAt);
        persisted.IsPrimary.Should().BeTrue();
        persisted.Version.Should().Be(1);

        persisted.Value.Should().Be(identifier.Value);
        persisted.NormalizedValue.Should().Be(identifier.NormalizedValue);

        // Deleted identifiers must not participate in ordinary lookup.
        var resolved = await store.GetAsync(
            identifier.Type,
            identifier.NormalizedValue,
            ct);

        resolved.Should().BeNull();

        // Deleted identifiers must not appear in active user identifiers.
        var activeIdentifiers = await store.GetByUserAsync(
            identifier.UserKey,
            ct);

        activeIdentifiers.Should().BeEmpty();
    }

    [Fact]
    public async Task DeleteAsync_WhenVersionIsStale_ThrowsConcurrency()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var identifier = CreateIdentifier(TenantA);

        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        identifier.MarkVerified(Now.AddMinutes(1));
        await store.SaveAsync(identifier, 0, ct: TestContext.Current.CancellationToken);

        var act = () => store.DeleteAsync(
            identifier.Id,
            expectedVersion: 0,
            Now.AddHours(1));

        await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();
    }

    // ============================================================
    // TENANT
    // ============================================================

    [Fact]
    public async Task AddAsync_WhenEntityBelongsToDifferentTenant_IsRejected()
    {
        await using var db = await CreateDatabaseAsync();

        var store = db.CreateStore(TenantA);
        var identifier = CreateIdentifier(TenantB);

        var act = () => store.AddAsync(identifier);

        await act.Should()
            .ThrowAsync<UAuthConflictException>();
    }

    [Fact]
    public async Task SaveAsync_WhenEntityBelongsToDifferentTenant_IsRejected()
    {
        await using var db = await CreateDatabaseAsync();

        var storeA = db.CreateStore(TenantA);
        var storeB = db.CreateStore(TenantB);

        var identifier = CreateIdentifier(TenantB);
        await storeB.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        var act = () => storeA.SaveAsync(
            identifier,
            expectedVersion: 0);

        await act.Should()
            .ThrowAsync<UAuthConflictException>();
    }

    [Fact]
    public async Task GetByIdAsync_IsTenantIsolated()
    {
        await using var db = await CreateDatabaseAsync();

        var storeA = db.CreateStore(TenantA);
        var storeB = db.CreateStore(TenantB);

        var identifier = CreateIdentifier(TenantB);
        await storeB.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        var result = await storeA.GetByIdAsync(identifier.Id, ct: TestContext.Current.CancellationToken);

        result.Should().BeNull();
    }

    // ============================================================
    // CANCELLATION
    // ============================================================

    [Fact]
    public async Task AddAsync_WhenCancelled_Throws()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var act = () => store.AddAsync(
            CreateIdentifier(TenantA),
            cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task GetByIdAsync_WhenCancelled_Throws()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var act = () => store.GetByIdAsync(
            Guid.NewGuid(),
            cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task QueryAsync_WhenCancelled_Throws()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var act = () => store.QueryAsync(
            new UserIdentifierQuery
            {
                UserKey = UserKey.New()
            },
            cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task ExistsAsync_TenantAny_FindsMatchingIdentifier()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var identifier = CreateIdentifier(TenantA);
        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        var result = await store.ExistsAsync(
    new IdentifierExistenceQuery(
        identifier.Type,
        identifier.NormalizedValue,
        IdentifierExistenceScope.TenantAny), ct: TestContext.Current.CancellationToken);

        result.Exists.Should().BeTrue();
        result.OwnerUserKey.Should().Be(identifier.UserKey);
        result.OwnerIdentifierId.Should().Be(identifier.Id);
    }

    [Fact]
    public async Task ExistsAsync_WithinUser_DoesNotMatchOtherUser()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var identifier = CreateIdentifier(TenantA);
        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        var result = await store.ExistsAsync(
    new IdentifierExistenceQuery(
        identifier.Type,
        identifier.NormalizedValue,
        IdentifierExistenceScope.WithinUser,
        UserKey: UserKey.New()), ct: TestContext.Current.CancellationToken);

        result.Exists.Should().BeFalse();
    }

    [Fact]
    public async Task ExistsAsync_TenantPrimaryOnly_IgnoresNonPrimary()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var identifier = CreateIdentifier(
            TenantA,
            isPrimary: false);

        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        var result = await store.ExistsAsync(
    new IdentifierExistenceQuery(
        identifier.Type,
        identifier.NormalizedValue,
        IdentifierExistenceScope.TenantPrimaryOnly), ct: TestContext.Current.CancellationToken);

        result.Exists.Should().BeFalse();
    }

    [Fact]
    public async Task ExistsAsync_ExcludeIdentifierId_ExcludesCurrentIdentifier()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var identifier = CreateIdentifier(TenantA);
        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        var result = await store.ExistsAsync(
        new IdentifierExistenceQuery(
            identifier.Type,
            identifier.NormalizedValue,
            IdentifierExistenceScope.TenantAny,
            ExcludeIdentifierId: identifier.Id), ct: TestContext.Current.CancellationToken);

        result.Exists.Should().BeFalse();
    }


    [Theory]
    [InlineData(UserIdentifierType.Username, "alice", "ALICE")]
    [InlineData(UserIdentifierType.Email, "alice@example.com", "ALICE@EXAMPLE.COM")]
    public async Task ExistsAsync_SoftDeletedIdentifier_RemainsReserved(UserIdentifierType type, string value, string normalizedValue)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var identifier = CreateIdentifier(
            TenantA,
            type: type,
            value: value,
            normalizedValue: normalizedValue,
            isPrimary: true);

        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            identifier.Id,
            expectedVersion: 0,
            Now.AddHours(1), ct: TestContext.Current.CancellationToken);

        // A deleted identifier still reserves its normalized value.
        var exists = await store.ExistsAsync(
            new IdentifierExistenceQuery(
                type,
                normalizedValue,
                IdentifierExistenceScope.TenantAny), ct: TestContext.Current.CancellationToken);

        exists.Exists.Should().BeTrue();
        exists.OwnerIdentifierId.Should().Be(identifier.Id);

        // Ordinary lookup must not resolve deleted identifiers.
        var lookup = await store.GetAsync(type, normalizedValue, ct: TestContext.Current.CancellationToken);
        lookup.Should().BeNull();

        // Excluding the matching identifier must still work.
        var excluded = await store.ExistsAsync(
            new IdentifierExistenceQuery(
                type,
                normalizedValue,
                IdentifierExistenceScope.TenantAny,
                ExcludeIdentifierId: identifier.Id), ct: TestContext.Current.CancellationToken);

        excluded.Exists.Should().BeFalse();
    }

    [Fact]
    public async Task GetByUsersAsync_ReturnsActiveIdentifiersForRequestedUsersOnly()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var userA = UserKey.New();
        var userB = UserKey.New();
        var userC = UserKey.New();

        var a = CreateIdentifier(
            TenantA, userA,
            value: "a@example.com",
            normalizedValue: "A@EXAMPLE.COM");

        var b = CreateIdentifier(
            TenantA, userB,
            value: "b@example.com",
            normalizedValue: "B@EXAMPLE.COM");

        var c = CreateIdentifier(
            TenantA, userC,
            value: "c@example.com",
            normalizedValue: "C@EXAMPLE.COM");

        await store.AddAsync(a, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(b, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(c, ct: TestContext.Current.CancellationToken);

        var result = await store.GetByUsersAsync(
            [userA, userB], ct: TestContext.Current.CancellationToken);

        result.Should().HaveCount(2);
        result.Select(x => x.UserKey)
            .Should()
            .BeEquivalentTo([userA, userB]);
    }

    [Fact]
    public async Task QueryAsync_WhenUserKeyMissing_ThrowsValidation()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var act = () => store.QueryAsync(
            new UserIdentifierQuery());

        await act.Should()
            .ThrowAsync<UAuthIdentifierValidationException>();
    }

    [Fact]
    public async Task QueryAsync_ByDefault_ExcludesDeleted()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var user = UserKey.New();

        var active = CreateIdentifier(
            TenantA, user,
            value: "active@example.com",
            normalizedValue: "ACTIVE@EXAMPLE.COM");

        var deleted = CreateIdentifier(
            TenantA, user,
            value: "deleted@example.com",
            normalizedValue: "DELETED@EXAMPLE.COM");

        await store.AddAsync(active, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(deleted, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            deleted.Id,
            0,
            Now.AddHours(1), ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new UserIdentifierQuery
            {
                UserKey = user
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Should().ContainSingle();
        result.Items.Single().Id.Should().Be(active.Id);
        result.TotalCount.Should().Be(1);
    }

    [Fact]
    public async Task QueryAsync_IncludeDeleted_ReturnsDeletedIdentifiers()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var user = UserKey.New();

        var active = CreateIdentifier(
            TenantA, user,
            value: "active@example.com",
            normalizedValue: "ACTIVE@EXAMPLE.COM");

        var deleted = CreateIdentifier(
            TenantA, user,
            value: "deleted@example.com",
            normalizedValue: "DELETED@EXAMPLE.COM");

        await store.AddAsync(active, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(deleted, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            deleted.Id,
            0,
            Now.AddHours(1), ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new UserIdentifierQuery
            {
                UserKey = user,
                DeletionFilter = SoftDeleteFilter.IncludeDeleted
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Should().HaveCount(2);
        result.TotalCount.Should().Be(2);
    }

    [Fact]
    public async Task QueryAsync_AppliesPagination()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var user = UserKey.New();

        for (var i = 0; i < 5; i++)
        {
            await store.AddAsync(
                CreateIdentifier(
                    TenantA,
                    user,
                    value: $"user{i}@example.com",
                    normalizedValue: $"USER{i}@EXAMPLE.COM",
                    createdAt: Now.AddMinutes(i)), ct: TestContext.Current.CancellationToken);
        }

        var result = await store.QueryAsync(
            new UserIdentifierQuery
            {
                UserKey = user,
                PageNumber = 2,
                PageSize = 2,
                SortBy = nameof(UserIdentifier.CreatedAt)
            }, ct: TestContext.Current.CancellationToken);

        result.TotalCount.Should().Be(5);
        result.Items.Should().HaveCount(2);
        result.PageNumber.Should().Be(2);
        result.PageSize.Should().Be(2);

        result.Items[0].CreatedAt.Should().Be(Now.AddMinutes(2));
        result.Items[1].CreatedAt.Should().Be(Now.AddMinutes(3));
    }

    [Fact]
    public async Task QueryAsync_SortByNormalizedValue_IsSupported()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var user = UserKey.New();

        await store.AddAsync(CreateIdentifier(
            TenantA, user,
            value: "c@example.com",
            normalizedValue: "C@EXAMPLE.COM"), ct: TestContext.Current.CancellationToken);

        await store.AddAsync(CreateIdentifier(
            TenantA, user,
            value: "a@example.com",
            normalizedValue: "A@EXAMPLE.COM"), ct: TestContext.Current.CancellationToken);

        await store.AddAsync(CreateIdentifier(
            TenantA, user,
            value: "b@example.com",
            normalizedValue: "B@EXAMPLE.COM"), ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new UserIdentifierQuery
            {
                UserKey = user,
                SortBy = nameof(UserIdentifier.NormalizedValue)
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Select(x => x.NormalizedValue)
            .Should()
            .ContainInOrder(
                "A@EXAMPLE.COM",
                "B@EXAMPLE.COM",
                "C@EXAMPLE.COM");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RestoreAsync_PreservesIdentifierState(bool isPrimary)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var identifier = CreateIdentifier(
            TenantA,
            isPrimary: isPrimary);

        identifier.MarkVerified(Now.AddMinutes(1));

        await store.AddAsync(identifier, ct);

        var deletedAt = Now.AddHours(1);
        var restoredAt = Now.AddHours(2);

        await store.DeleteAsync(identifier.Id, 0, deletedAt, ct);

        var deleted = await store.GetByIdAsync(identifier.Id, ct);

        deleted.Should().NotBeNull();
        deleted!.IsDeleted.Should().BeTrue();
        deleted.IsPrimary.Should().Be(isPrimary);
        deleted.IsVerified.Should().BeTrue();
        deleted.Version.Should().Be(1);

        await store.RestoreAsync(identifier.Id, 1, restoredAt, ct);

        var restored = await store.GetByIdAsync(identifier.Id, ct);

        restored.Should().NotBeNull();
        restored!.Id.Should().Be(identifier.Id);
        restored.Tenant.Should().Be(identifier.Tenant);
        restored.UserKey.Should().Be(identifier.UserKey);
        restored.Type.Should().Be(identifier.Type);
        restored.Value.Should().Be(identifier.Value);
        restored.NormalizedValue.Should().Be(identifier.NormalizedValue);
        restored.IsPrimary.Should().Be(isPrimary);
        restored.IsVerified.Should().BeTrue();
        restored.IsDeleted.Should().BeFalse();
        restored.DeletedAt.Should().BeNull();
        restored.CreatedAt.Should().Be(identifier.CreatedAt);
        restored.UpdatedAt.Should().Be(restoredAt);
        restored.Version.Should().Be(2);

        var resolved = await store.GetAsync(
            identifier.Type,
            identifier.NormalizedValue,
            ct);

        resolved.Should().NotBeNull();
        resolved!.Id.Should().Be(identifier.Id);

        var activeIdentifiers = await store.GetByUserAsync(
            identifier.UserKey,
            ct);

        activeIdentifiers.Should().ContainSingle(
            x => x.Id == identifier.Id);
    }

    [Fact]
    public async Task RestoreAsync_WhenAnotherPrimaryExists_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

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
            normalizedValue: "REPLACEMENT@EXAMPLE.COM",
            isPrimary: true);

        await store.AddAsync(original, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(original.Id, 0, deletedAt, ct);

        await store.AddAsync(replacement, ct);

        var act = () => store.RestoreAsync(
            original.Id,
            expectedVersion: 1,
            Now.AddHours(2),
            ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthIdentifierConflictException>();

        exception.Which.Code.Should()
            .Be("identifier_primary_conflict");

        var persistedOriginal = await store.GetByIdAsync(
            original.Id, ct);

        var persistedReplacement = await store.GetByIdAsync(
            replacement.Id, ct);

        persistedOriginal.Should().NotBeNull();
        persistedOriginal!.IsDeleted.Should().BeTrue();
        persistedOriginal.IsPrimary.Should().BeTrue();
        persistedOriginal.DeletedAt.Should().Be(deletedAt);
        persistedOriginal.Version.Should().Be(1);

        persistedReplacement.Should().NotBeNull();
        persistedReplacement!.IsDeleted.Should().BeFalse();
        persistedReplacement.IsPrimary.Should().BeTrue();
        persistedReplacement.Version.Should().Be(0);

        var activeIdentifiers = await store.GetByUserAsync(user, ct);

        activeIdentifiers.Should().ContainSingle();
        activeIdentifiers.Single().Id.Should().Be(replacement.Id);
    }

    [Fact]
    public async Task RestoreAsync_WhenPrimaryConflictIsRemoved_Succeeds()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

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
            normalizedValue: "REPLACEMENT@EXAMPLE.COM",
            isPrimary: true);

        await store.AddAsync(original, ct);

        await store.DeleteAsync(
            original.Id, 0, Now.AddHours(1), ct);

        await store.AddAsync(replacement, ct);

        await store.DeleteAsync(
            replacement.Id, 0, Now.AddHours(2), ct);

        await store.RestoreAsync(
            original.Id, 1, Now.AddHours(3), ct);

        var restored = await store.GetByIdAsync(original.Id, ct);
        var deleted = await store.GetByIdAsync(replacement.Id, ct);

        restored.Should().NotBeNull();
        restored!.IsDeleted.Should().BeFalse();
        restored.IsPrimary.Should().BeTrue();
        restored.Version.Should().Be(2);

        deleted.Should().NotBeNull();
        deleted!.IsDeleted.Should().BeTrue();
        deleted.IsPrimary.Should().BeTrue();
        deleted.Version.Should().Be(1);

        var activeIdentifiers = await store.GetByUserAsync(user, ct);

        activeIdentifiers.Should().ContainSingle();
        activeIdentifiers.Single().Id.Should().Be(original.Id);
    }

    [Fact]
    public async Task AddAsync_WhenDeletedIdentifierReservesValue_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var original = CreateIdentifier(TenantA);

        await store.AddAsync(original, ct);

        await store.DeleteAsync(
            original.Id, 0, Now.AddHours(1), ct);

        var replacement = CreateIdentifier(
            TenantA,
            userKey: UserKey.New(),
            type: original.Type,
            value: original.Value,
            normalizedValue: original.NormalizedValue);

        var act = () => store.AddAsync(replacement, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthIdentifierConflictException>();

        exception.Which.Code.Should()
            .Be("identifier_already_exists");

        var persisted = await store.GetByIdAsync(original.Id, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeTrue();
        persisted.Version.Should().Be(1);

        (await store.GetByIdAsync(replacement.Id, ct))
            .Should().BeNull();
    }

    [Fact]
    public async Task PurgeAsync_ReleasesIdentifierReservation()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var original = CreateIdentifier(
            TenantA,
            isPrimary: true);

        await store.AddAsync(original, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(original.Id, 0, deletedAt, ct);

        await store.PurgeAsync(
            original.Id,
            expectedVersion: 1,
            deletedBeforeOrAt: deletedAt,
            ct: ct);

        (await store.GetByIdAsync(original.Id, ct))
            .Should().BeNull();

        (await store.ExistsAsync(original.Id, ct))
            .Should().BeFalse();

        var reservation = await store.ExistsAsync(
            new IdentifierExistenceQuery(
                original.Type,
                original.NormalizedValue,
                IdentifierExistenceScope.TenantAny),
            ct);

        reservation.Exists.Should().BeFalse();

        var replacement = CreateIdentifier(
            TenantA,
            userKey: UserKey.New(),
            type: original.Type,
            value: original.Value,
            normalizedValue: original.NormalizedValue,
            isPrimary: true);

        await store.AddAsync(replacement, ct);

        var resolved = await store.GetAsync(
            replacement.Type,
            replacement.NormalizedValue,
            ct);

        resolved.Should().NotBeNull();
        resolved!.Id.Should().Be(replacement.Id);
        resolved.UserKey.Should().Be(replacement.UserKey);
        resolved.IsDeleted.Should().BeFalse();
        resolved.IsPrimary.Should().BeTrue();
        resolved.Version.Should().Be(0);
    }

    [Theory]
    [InlineData(false, "entity_not_deleted")]
    [InlineData(true, "purge_minimum_deletion_age_not_met")]
    public async Task PurgeAsync_WhenLifecycleRequirementsAreNotMet_ThrowsConflict(
    bool softDelete,
    string expectedCode)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var identifier = CreateIdentifier(
            TenantA,
            isPrimary: true);

        await store.AddAsync(identifier, ct);

        var deletedAt = Now.AddHours(1);

        if (softDelete)
        {
            await store.DeleteAsync(
                identifier.Id, 0, deletedAt, ct);
        }

        var expectedVersion = softDelete ? 1 : 0;

        var act = () => store.PurgeAsync(
            identifier.Id,
            expectedVersion,
            deletedBeforeOrAt: deletedAt.AddTicks(-1),
            ct: ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should().Be(expectedCode);

        var persisted = await store.GetByIdAsync(identifier.Id, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().Be(softDelete);
        persisted.IsPrimary.Should().BeTrue();
        persisted.Version.Should().Be(expectedVersion);
        persisted.DeletedAt.Should().Be(
            softDelete ? deletedAt : (DateTimeOffset?)null);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenVersionIsStale_ThrowsConcurrency(bool purge)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var identifier = CreateIdentifier(
            TenantA,
            isPrimary: true);

        await store.AddAsync(identifier, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(identifier.Id, 0, deletedAt, ct);

        Func<Task> act = () => purge
            ? store.PurgeAsync(identifier.Id, 0, deletedAt, ct)
            : store.RestoreAsync(identifier.Id, 0, Now.AddHours(2), ct);

        await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();

        var persisted = await store.GetByIdAsync(identifier.Id, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeTrue();
        persisted.IsPrimary.Should().BeTrue();
        persisted.DeletedAt.Should().Be(deletedAt);
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task DeleteAndRestore_WhenRepeated_PreserveVersionsAndTimestamps()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var identifier = CreateIdentifier(
            TenantA,
            isPrimary: true);

        await store.AddAsync(identifier, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(identifier.Id, 0, deletedAt, ct);

        await store.DeleteAsync(
            identifier.Id, 1, Now.AddHours(2), ct);

        var deleted = await store.GetByIdAsync(identifier.Id, ct);

        deleted.Should().NotBeNull();
        deleted!.IsDeleted.Should().BeTrue();
        deleted.IsPrimary.Should().BeTrue();
        deleted.DeletedAt.Should().Be(deletedAt);
        deleted.UpdatedAt.Should().Be(deletedAt);
        deleted.Version.Should().Be(1);

        var restoredAt = Now.AddHours(3);

        await store.RestoreAsync(identifier.Id, 1, restoredAt, ct);

        await store.RestoreAsync(
            identifier.Id, 2, Now.AddHours(4), ct);

        var restored = await store.GetByIdAsync(identifier.Id, ct);

        restored.Should().NotBeNull();
        restored!.IsDeleted.Should().BeFalse();
        restored.IsPrimary.Should().BeTrue();
        restored.DeletedAt.Should().BeNull();
        restored.UpdatedAt.Should().Be(restoredAt);
        restored.Version.Should().Be(2);
    }

    [Theory]
    [InlineData(false, "invalid_lifecycle_transition")]
    [InlineData(true, "cannot_update_deleted_entity")]
    public async Task SaveAsync_WhenLifecycleInvariantIsViolated_ThrowsConflict(bool softDelete, string expectedCode)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var identifier = CreateIdentifier(
            TenantA,
            isPrimary: true);

        await store.AddAsync(identifier, ct);

        var deletedAt = Now.AddHours(1);

        if (softDelete)
        {
            await store.DeleteAsync(
                identifier.Id, 0, deletedAt, ct);
        }

        var entity = await store.GetByIdAsync(identifier.Id, ct);

        entity.Should().NotBeNull();

        if (softDelete)
        {
            entity!.Restore(Now.AddHours(2));
        }
        else
        {
            entity!.MarkDeleted(deletedAt);
        }

        var expectedVersion = softDelete ? 1 : 0;

        var act = () => store.SaveAsync(
            entity,
            expectedVersion,
            ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should().Be(expectedCode);

        var persisted = await store.GetByIdAsync(identifier.Id, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().Be(softDelete);
        persisted.IsPrimary.Should().BeTrue();
        persisted.Version.Should().Be(expectedVersion);
        persisted.DeletedAt.Should().Be(softDelete ? deletedAt : (DateTimeOffset?)null);
    }

    [Fact]
    public async Task QueryAsync_OnlyDeleted_ReturnsOnlyDeletedIdentifiers()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var user = UserKey.New();

        var active = CreateIdentifier(
            TenantA,
            user,
            value: "active@example.com",
            normalizedValue: "ACTIVE@EXAMPLE.COM");

        var deleted = CreateIdentifier(
            TenantA,
            user,
            value: "deleted@example.com",
            normalizedValue: "DELETED@EXAMPLE.COM");

        var restored = CreateIdentifier(
            TenantA,
            user,
            value: "restored@example.com",
            normalizedValue: "RESTORED@EXAMPLE.COM");

        await store.AddAsync(active, ct);
        await store.AddAsync(deleted, ct);
        await store.AddAsync(restored, ct);

        await store.DeleteAsync(
            deleted.Id, 0, Now.AddHours(1), ct);

        await store.DeleteAsync(
            restored.Id, 0, Now.AddHours(1), ct);

        await store.RestoreAsync(
            restored.Id, 1, Now.AddHours(2), ct);

        var result = await store.QueryAsync(
            new UserIdentifierQuery
            {
                UserKey = user,
                DeletionFilter = SoftDeleteFilter.OnlyDeleted
            },
            ct);

        result.TotalCount.Should().Be(1);
        result.Items.Should().ContainSingle();
        result.Items.Single().Id.Should().Be(deleted.Id);
        result.Items.Single().IsDeleted.Should().BeTrue();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenIdentifierBelongsToAnotherTenant_ThrowsNotFound(bool purge)
    {
        await using var db = await CreateDatabaseAsync();

        var storeA = db.CreateStore(TenantA);
        var storeB = db.CreateStore(TenantB);

        var ct = TestContext.Current.CancellationToken;

        var identifier = CreateIdentifier(TenantB);

        await storeB.AddAsync(identifier, ct);

        var deletedAt = Now.AddHours(1);

        await storeB.DeleteAsync(
            identifier.Id, 0, deletedAt, ct);

        Func<Task> act = () => purge
            ? storeA.PurgeAsync(identifier.Id, 1, deletedAt, ct)
            : storeA.RestoreAsync(identifier.Id, 1, Now.AddHours(2), ct);

        await act.Should()
            .ThrowAsync<UAuthNotFoundException>();

        var persisted = await storeB.GetByIdAsync(identifier.Id, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeTrue();
        persisted.DeletedAt.Should().Be(deletedAt);
        persisted.Version.Should().Be(1);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenCancelled_DoesNotModifyIdentifier(bool purge)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var identifier = CreateIdentifier(
            TenantA,
            isPrimary: true);

        await store.AddAsync(identifier, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(identifier.Id, 0, deletedAt, ct);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Func<Task> act = () => purge
            ? store.PurgeAsync(identifier.Id, 1, deletedAt, cts.Token)
            : store.RestoreAsync(identifier.Id, 1, Now.AddHours(2), cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        var persisted = await store.GetByIdAsync(identifier.Id, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeTrue();
        persisted.IsPrimary.Should().BeTrue();
        persisted.DeletedAt.Should().Be(deletedAt);
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task SetPrimaryAsync_ReplacesExistingPrimaryAtomically()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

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

        var changedAt = Now.AddHours(1);

        await db.ExecuteAtomicAsync(
            atomicCt => store.SetPrimaryAsync(
                replacement.Id,
                expectedVersion: 0,
                changedAt,
                atomicCt),
            ct);

        var persistedOriginal = await store.GetByIdAsync(
            original.Id, ct);

        var persistedReplacement = await store.GetByIdAsync(
            replacement.Id, ct);

        persistedOriginal.Should().NotBeNull();
        persistedOriginal!.IsPrimary.Should().BeFalse();
        persistedOriginal.IsDeleted.Should().BeFalse();
        persistedOriginal.UpdatedAt.Should().Be(changedAt);
        persistedOriginal.Version.Should().Be(1);

        persistedReplacement.Should().NotBeNull();
        persistedReplacement!.IsPrimary.Should().BeTrue();
        persistedReplacement.IsDeleted.Should().BeFalse();
        persistedReplacement.UpdatedAt.Should().Be(changedAt);
        persistedReplacement.Version.Should().Be(1);

        var identifiers = await store.GetByUserAsync(user, ct);

        identifiers.Should().HaveCount(2);
        identifiers.Should().ContainSingle(x => x.IsPrimary);
    }

    [Fact]
    public async Task SetPrimaryAsync_WhenNoPrimaryExists_AssignsPrimary()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var identifier = CreateIdentifier(TenantA);

        await store.AddAsync(identifier, ct);

        var changedAt = Now.AddHours(1);

        await db.ExecuteAtomicAsync(
            atomicCt => store.SetPrimaryAsync(
                identifier.Id,
                expectedVersion: 0,
                changedAt,
                atomicCt),
            ct);

        var persisted = await store.GetByIdAsync(
            identifier.Id, ct);

        persisted.Should().NotBeNull();
        persisted!.IsPrimary.Should().BeTrue();
        persisted.IsDeleted.Should().BeFalse();
        persisted.UpdatedAt.Should().Be(changedAt);
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task SetPrimaryAsync_WhenVersionIsStale_PreservesExistingPrimary()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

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

        replacement.MarkVerified(Now.AddMinutes(1));

        await store.SaveAsync(
            replacement,
            expectedVersion: 0,
            ct: ct);

        var act = () => db.ExecuteAtomicAsync(
            atomicCt => store.SetPrimaryAsync(
                replacement.Id,
                expectedVersion: 0,
                Now.AddHours(1),
                atomicCt),
            ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();

        exception.Which.Code.Should()
            .Be("identifier_concurrency_conflict");

        var persistedOriginal = await store.GetByIdAsync(
            original.Id, ct);

        var persistedReplacement = await store.GetByIdAsync(
            replacement.Id, ct);

        persistedOriginal.Should().NotBeNull();
        persistedOriginal!.IsPrimary.Should().BeTrue();
        persistedOriginal.Version.Should().Be(0);

        persistedReplacement.Should().NotBeNull();
        persistedReplacement!.IsPrimary.Should().BeFalse();
        persistedReplacement.IsVerified.Should().BeTrue();
        persistedReplacement.Version.Should().Be(1);
    }

    [Fact]
    public async Task SetPrimaryAsync_WhenIdentifierIsDeleted_ThrowsNotFound()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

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

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(
            replacement.Id, 0, deletedAt, ct);

        var act = () => db.ExecuteAtomicAsync(
            atomicCt => store.SetPrimaryAsync(
                replacement.Id,
                expectedVersion: 1,
                Now.AddHours(2),
                atomicCt),
            ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthIdentifierNotFoundException>();

        exception.Which.Code.Should().Be("identifier_not_found");

        var persistedOriginal = await store.GetByIdAsync(
            original.Id, ct);

        var persistedReplacement = await store.GetByIdAsync(
            replacement.Id, ct);

        persistedOriginal.Should().NotBeNull();
        persistedOriginal!.IsPrimary.Should().BeTrue();
        persistedOriginal.Version.Should().Be(0);

        persistedReplacement.Should().NotBeNull();
        persistedReplacement!.IsDeleted.Should().BeTrue();
        persistedReplacement.IsPrimary.Should().BeFalse();
        persistedReplacement.DeletedAt.Should().Be(deletedAt);
        persistedReplacement.Version.Should().Be(1);
    }

    [Fact]
    public async Task SetPrimaryAsync_WhenAlreadyPrimary_ThrowsValidation()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var identifier = CreateIdentifier(
            TenantA,
            isPrimary: true);

        await store.AddAsync(identifier, ct);

        var act = () => db.ExecuteAtomicAsync(
            atomicCt => store.SetPrimaryAsync(
                identifier.Id,
                expectedVersion: 0,
                Now.AddHours(1),
                atomicCt),
            ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthIdentifierValidationException>();

        exception.Which.Code.Should()
            .Be("identifier_already_primary");

        var persisted = await store.GetByIdAsync(
            identifier.Id, ct);

        persisted.Should().NotBeNull();
        persisted!.IsPrimary.Should().BeTrue();
        persisted.UpdatedAt.Should().BeNull();
        persisted.Version.Should().Be(0);
    }

    [Fact]
    public async Task SetPrimaryAsync_DoesNotModifyDeletedPrimary()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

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

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(
            original.Id, 0, deletedAt, ct);

        await db.ExecuteAtomicAsync(
            atomicCt => store.SetPrimaryAsync(
                replacement.Id,
                expectedVersion: 0,
                Now.AddHours(2),
                atomicCt),
            ct);

        var persistedOriginal = await store.GetByIdAsync(
            original.Id, ct);

        var persistedReplacement = await store.GetByIdAsync(
            replacement.Id, ct);

        persistedOriginal.Should().NotBeNull();
        persistedOriginal!.IsDeleted.Should().BeTrue();
        persistedOriginal.IsPrimary.Should().BeTrue();
        persistedOriginal.DeletedAt.Should().Be(deletedAt);
        persistedOriginal.UpdatedAt.Should().Be(deletedAt);
        persistedOriginal.Version.Should().Be(1);

        persistedReplacement.Should().NotBeNull();
        persistedReplacement!.IsDeleted.Should().BeFalse();
        persistedReplacement.IsPrimary.Should().BeTrue();
        persistedReplacement.Version.Should().Be(1);

        var activeIdentifiers = await store.GetByUserAsync(
            user, ct);

        activeIdentifiers.Should().ContainSingle();
        activeIdentifiers.Single().Id.Should().Be(replacement.Id);
    }

    [Fact]
    public async Task SetPrimaryAsync_OnlyReplacesPrimaryWithinSameScope()
    {
        await using var db = await CreateDatabaseAsync();

        var storeA = db.CreateStore(TenantA);
        var storeB = db.CreateStore(TenantB);

        var ct = TestContext.Current.CancellationToken;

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

        var differentType = CreateIdentifier(
            TenantA,
            user,
            type: UserIdentifierType.Username,
            value: "username",
            normalizedValue: "USERNAME",
            isPrimary: true);

        var differentUser = CreateIdentifier(
            TenantA,
            UserKey.New(),
            value: "another@example.com",
            normalizedValue: "ANOTHER@EXAMPLE.COM",
            isPrimary: true);

        var differentTenant = CreateIdentifier(
            TenantB,
            user,
            value: "original@example.com",
            normalizedValue: "ORIGINAL@EXAMPLE.COM",
            isPrimary: true);

        await storeA.AddAsync(original, ct);
        await storeA.AddAsync(replacement, ct);
        await storeA.AddAsync(differentType, ct);
        await storeA.AddAsync(differentUser, ct);
        await storeB.AddAsync(differentTenant, ct);

        await db.ExecuteAtomicAsync(
            atomicCt => storeA.SetPrimaryAsync(
                replacement.Id,
                expectedVersion: 0,
                Now.AddHours(1),
                atomicCt),
            ct);

        var previous = await storeA.GetByIdAsync(original.Id, ct);
        var current = await storeA.GetByIdAsync(replacement.Id, ct);

        previous!.IsPrimary.Should().BeFalse();
        previous.Version.Should().Be(1);

        current!.IsPrimary.Should().BeTrue();
        current.Version.Should().Be(1);

        var unaffected = new[]
        {
        await storeA.GetByIdAsync(differentType.Id, ct),
        await storeA.GetByIdAsync(differentUser.Id, ct),
        await storeB.GetByIdAsync(differentTenant.Id, ct)
    };

        foreach (var identifier in unaffected)
        {
            identifier.Should().NotBeNull();
            identifier!.IsPrimary.Should().BeTrue();
            identifier.IsDeleted.Should().BeFalse();
            identifier.Version.Should().Be(0);
            identifier.UpdatedAt.Should().BeNull();
        }
    }

    [Fact]
    public async Task SetPrimaryAsync_WhenAtomicOperationFails_RollsBackBothIdentifiers()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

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

        var changedAt = Now.AddHours(1);

        var act = () => db.ExecuteAtomicAsync(
            async atomicCt =>
            {
                await store.SetPrimaryAsync(
                    replacement.Id,
                    expectedVersion: 0,
                    changedAt,
                    atomicCt);

                var previous = await store.GetByIdAsync(
                    original.Id, atomicCt);

                var current = await store.GetByIdAsync(
                    replacement.Id, atomicCt);

                previous.Should().NotBeNull();
                previous!.IsPrimary.Should().BeFalse();
                previous.Version.Should().Be(1);

                current.Should().NotBeNull();
                current!.IsPrimary.Should().BeTrue();
                current.Version.Should().Be(1);

                throw new InvalidOperationException(
                    "simulated_atomic_failure");
            },
            ct);

        await act.Should()
            .ThrowAsync<InvalidOperationException>()
            .WithMessage("simulated_atomic_failure");

        var persistedOriginal = await store.GetByIdAsync(
            original.Id, ct);

        var persistedReplacement = await store.GetByIdAsync(
            replacement.Id, ct);

        persistedOriginal.Should().NotBeNull();
        persistedOriginal!.IsPrimary.Should().BeTrue();
        persistedOriginal.Version.Should().Be(0);
        persistedOriginal.UpdatedAt.Should().BeNull();

        persistedReplacement.Should().NotBeNull();
        persistedReplacement!.IsPrimary.Should().BeFalse();
        persistedReplacement.Version.Should().Be(0);
        persistedReplacement.UpdatedAt.Should().BeNull();

        var identifiers = await store.GetByUserAsync(user, ct);

        identifiers.Should().HaveCount(2);
        identifiers.Should().ContainSingle(x => x.IsPrimary);
    }

    // TODO: Think these about with UniquenessScope
    //[Fact]
    //public async Task AddAsync_DuplicateNormalizedValue_IsRejected()
    //{
    //    await using var db = await CreateDatabaseAsync();
    //    var store = db.CreateStore(TenantA);

    //    var first = CreateIdentifier(
    //        TenantA,
    //        userKey: UserKey.New(),
    //        value: "first@example.com",
    //        normalizedValue: "SAME@EXAMPLE.COM");

    //    var second = CreateIdentifier(
    //        TenantA,
    //        userKey: UserKey.New(),
    //        value: "second@example.com",
    //        normalizedValue: "SAME@EXAMPLE.COM");

    //    await store.AddAsync(first);

    //    var act = () => store.AddAsync(second);

    //    await act.Should().ThrowAsync<Exception>();

    //    (await store.GetByIdAsync(first.Id))
    //        .Should().NotBeNull();

    //    (await store.GetByIdAsync(second.Id))
    //        .Should().BeNull();
    //}

    //[Fact]
    //public async Task AddAsync_SoftDeletedNormalizedValue_RemainsReserved()
    //{
    //    await using var db = await CreateDatabaseAsync();
    //    var store = db.CreateStore(TenantA);

    //    var first = CreateIdentifier(
    //        TenantA,
    //        normalizedValue: "RESERVED@EXAMPLE.COM");

    //    await store.AddAsync(first);

    //    await store.DeleteAsync(
    //        first.Id,
    //        expectedVersion: 0,
    //        DeleteMode.Soft,
    //        Now.AddHours(1));

    //    var second = CreateIdentifier(
    //        TenantA,
    //        userKey: UserKey.New(),
    //        value: "reserved@example.com",
    //        normalizedValue: "RESERVED@EXAMPLE.COM");

    //    var act = () => store.AddAsync(second);

    //    await act.Should().ThrowAsync<Exception>();

    //    (await store.GetByIdAsync(second.Id))
    //        .Should().BeNull();
    //}

    //[Fact]
    //public async Task SaveAsync_DuplicateNormalizedValue_IsRejected()
    //{
    //    await using var db = await CreateDatabaseAsync();
    //    var store = db.CreateStore(TenantA);

    //    var first = CreateIdentifier(
    //        TenantA,
    //        value: "first@example.com",
    //        normalizedValue: "FIRST@EXAMPLE.COM");

    //    var second = CreateIdentifier(
    //        TenantA,
    //        value: "second@example.com",
    //        normalizedValue: "SECOND@EXAMPLE.COM");

    //    await store.AddAsync(first);
    //    await store.AddAsync(second);

    //    second.ChangeValue(
    //        "first@example.com",
    //        "FIRST@EXAMPLE.COM",
    //        Now.AddMinutes(1));

    //    var act = () => store.SaveAsync(
    //        second,
    //        expectedVersion: 0);

    //    await act.Should().ThrowAsync<Exception>();

    //    var persisted = await store.GetByIdAsync(second.Id);

    //    persisted.Should().NotBeNull();
    //    persisted!.NormalizedValue.Should().Be("SECOND@EXAMPLE.COM");
    //}
}
