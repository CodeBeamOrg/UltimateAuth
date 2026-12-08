using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.Reference;
using AwesomeAssertions;

namespace CodeBeam.UltimateAuth.Tests.Unit.Users.Contracts;

public abstract class UserProfileStoreContractTests
{
    protected abstract Task<IUserProfileStoreTestDatabase> CreateDatabaseAsync();

    protected static readonly TenantKey TenantA = TenantKey.FromExternal("tenant-a");
    protected static readonly TenantKey TenantB = TenantKey.FromExternal("tenant-b");
    protected static readonly DateTimeOffset Now = new(2026, 1, 15, 12, 0, 0, TimeSpan.Zero);

    protected static UserProfile CreateProfile(
        TenantKey tenant,
        UserKey? userKey = null,
        ProfileKey? profileKey = null,
        DateTimeOffset? createdAt = null,
        string? firstName = "Alice",
        string? lastName = "Example",
        string? displayName = "Alice Example")
    {
        return UserProfile.Create(
            id: null,
            tenant: tenant,
            userKey: userKey ?? UserKey.New(),
            profileKey: profileKey,
            createdAt: createdAt ?? Now,
            firstName: firstName,
            lastName: lastName,
            displayName: displayName,
            birthDate: null,
            gender: null,
            bio: null,
            language: null,
            timezone: null,
            culture: null);
    }

    // ============================================================
    // ADD / GET / EXISTS
    // ============================================================

    [Fact]
    public async Task AddAsync_PersistsProfile()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var profile = CreateProfile(TenantA);

        await store.AddAsync(profile, ct: TestContext.Current.CancellationToken);

        var key = new UserProfileKey(
            TenantA,
            profile.UserKey,
            profile.ProfileKey);

        var persisted = await store.GetAsync(key, ct: TestContext.Current.CancellationToken);

        persisted.Should().NotBeNull();
        persisted!.Id.Should().Be(profile.Id);
        persisted.Tenant.Should().Be(TenantA);
        persisted.UserKey.Should().Be(profile.UserKey);
        persisted.ProfileKey.Should().Be(profile.ProfileKey);
        persisted.FirstName.Should().Be("Alice");
        persisted.LastName.Should().Be("Example");
        persisted.DisplayName.Should().Be("Alice Example");
        persisted.CreatedAt.Should().Be(Now);
        persisted.Version.Should().Be(0);
        persisted.IsDeleted.Should().BeFalse();
    }

    [Fact]
    public async Task GetAsync_WhenMissing_ReturnsNull()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var result = await store.GetAsync(
            new UserProfileKey(
                TenantA,
                UserKey.New(),
                ProfileKey.Default), ct: TestContext.Current.CancellationToken);

        result.Should().BeNull();
    }

    [Fact]
    public async Task ExistsAsync_WhenPresent_ReturnsTrue()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var profile = CreateProfile(TenantA);
        await store.AddAsync(profile, ct: TestContext.Current.CancellationToken);

        var result = await store.ExistsAsync(
            new UserProfileKey(
                TenantA,
                profile.UserKey,
                profile.ProfileKey), ct: TestContext.Current.CancellationToken);

        result.Should().BeTrue();
    }

    [Fact]
    public async Task ExistsAsync_WhenMissing_ReturnsFalse()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var result = await store.ExistsAsync(
            new UserProfileKey(
                TenantA,
                UserKey.New(),
                ProfileKey.Default), ct: TestContext.Current.CancellationToken);

        result.Should().BeFalse();
    }

    [Fact]
    public async Task AddAsync_WhenSameUserAndProfileKeyAlreadyExists_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var user = UserKey.New();

        await store.AddAsync(
            CreateProfile(TenantA, user), ct: TestContext.Current.CancellationToken);

        var duplicate = CreateProfile(
            TenantA,
            user,
            ProfileKey.Default);

        var act = () => store.AddAsync(duplicate);

        await act.Should()
            .ThrowAsync<UAuthConflictException>();
    }

    [Fact]
    public async Task SameUser_CanHaveDifferentProfileKeys()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var user = UserKey.New();

        var defaultProfile = CreateProfile(
            TenantA,
            user,
            ProfileKey.Default);

        var secondaryKey = ProfileKey.Parse("work", null);

        var workProfile = CreateProfile(
            TenantA,
            user,
            secondaryKey);

        await store.AddAsync(defaultProfile, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(workProfile, ct: TestContext.Current.CancellationToken);

        var profiles = await store.GetAllProfilesByUserAsync(user, ct: TestContext.Current.CancellationToken);

        profiles.Should().HaveCount(2);
        profiles.Select(x => x.ProfileKey)
            .Should()
            .BeEquivalentTo([ProfileKey.Default, secondaryKey]);
    }

    [Fact]
    public async Task AddAsync_WhenVersionIsNotZero_IsRejected()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var profile = CreateProfile(TenantA);
        profile.Version = 42;

        var act = () => store.AddAsync(profile);

        await act.Should()
            .ThrowAsync<InvalidOperationException>();
    }

    // ============================================================
    // SAVE
    // ============================================================

    [Fact]
    public async Task SaveAsync_PersistsAllMutableFields_AndIncrementsVersion()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var profile = CreateProfile(TenantA);

        await store.AddAsync(profile, ct: TestContext.Current.CancellationToken);

        var changedAt = Now.AddMinutes(10);

        profile.UpdateName(
            "Bob",
            "Changed",
            "Bob Changed",
            changedAt);

        profile.UpdatePersonalInfo(
            new DateOnly(1990, 5, 10),
            "male",
            "Updated bio",
            changedAt);

        profile.UpdateLocalization(
            "tr",
            "Europe/Istanbul",
            "tr-TR",
            changedAt);

        profile.UpdateMetadata(
            new Dictionary<string, string>
            {
                ["department"] = "engineering",
                ["region"] = "emea"
            },
            changedAt);

        await store.SaveAsync(
            profile,
            expectedVersion: 0, ct: TestContext.Current.CancellationToken);

        var persisted = await store.GetAsync(
            new UserProfileKey(
                TenantA,
                profile.UserKey,
                profile.ProfileKey), ct: TestContext.Current.CancellationToken);

        persisted.Should().NotBeNull();

        persisted!.FirstName.Should().Be("Bob");
        persisted.LastName.Should().Be("Changed");
        persisted.DisplayName.Should().Be("Bob Changed");

        persisted.BirthDate.Should().Be(new DateOnly(1990, 5, 10));
        persisted.Gender.Should().Be("male");
        persisted.Bio.Should().Be("Updated bio");

        persisted.Language.Should().Be("tr");
        persisted.TimeZone.Should().Be("Europe/Istanbul");
        persisted.Culture.Should().Be("tr-TR");

        persisted.Metadata.Should().NotBeNull();
        persisted.Metadata!["department"].Should().Be("engineering");
        persisted.Metadata["region"].Should().Be("emea");

        persisted.UpdatedAt.Should().Be(changedAt);
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task SaveAsync_WhenMissing_ThrowsNotFound()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var profile = CreateProfile(TenantA);

        var act = () => store.SaveAsync(
            profile,
            expectedVersion: 0);

        await act.Should()
            .ThrowAsync<UAuthNotFoundException>();
    }

    [Fact]
    public async Task SaveAsync_WhenVersionIsStale_ThrowsConcurrency()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var profile = CreateProfile(TenantA);
        await store.AddAsync(profile, ct: TestContext.Current.CancellationToken);

        profile.UpdateName(
            "First",
            "Update",
            "First Update",
            Now.AddMinutes(1));

        await store.SaveAsync(profile, 0, ct: TestContext.Current.CancellationToken);

        profile.UpdateName(
            "Second",
            "Update",
            "Second Update",
            Now.AddMinutes(2));

        var act = () => store.SaveAsync(
            profile,
            expectedVersion: 0);

        await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();
    }

    // ============================================================
    // DELETE
    // ============================================================

    [Fact]
    public async Task DeleteAsync_Soft_PreservesProfileAndDeletionState()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var profile = CreateProfile(TenantA);
        await store.AddAsync(profile, ct: TestContext.Current.CancellationToken);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(
            new UserProfileKey(
                TenantA,
                profile.UserKey,
                profile.ProfileKey),
            expectedVersion: 0,
            deletedAt, ct: TestContext.Current.CancellationToken);

        var persisted = await store.GetAsync(
            new UserProfileKey(
                TenantA,
                profile.UserKey,
                profile.ProfileKey), ct: TestContext.Current.CancellationToken);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeTrue();
        persisted.DeletedAt.Should().Be(deletedAt);
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task DeleteAsync_WhenMissing_ThrowsNotFound()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var act = () => store.DeleteAsync(
            new UserProfileKey(
                TenantA,
                UserKey.New(),
                ProfileKey.Default),
            0,
            Now);

        await act.Should()
            .ThrowAsync<UAuthNotFoundException>();
    }

    [Fact]
    public async Task DeleteAsync_WhenVersionIsStale_ThrowsConcurrency()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var profile = CreateProfile(TenantA);
        var key = new UserProfileKey(
            TenantA,
            profile.UserKey,
            profile.ProfileKey);

        await store.AddAsync(profile, ct: TestContext.Current.CancellationToken);

        profile.UpdateName(
            "Changed",
            null,
            null,
            Now.AddMinutes(1));

        await store.SaveAsync(profile, 0, ct: TestContext.Current.CancellationToken);

        var act = () => store.DeleteAsync(
            key,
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
        var profile = CreateProfile(TenantB);

        var act = () => store.AddAsync(profile);

        await act.Should()
            .ThrowAsync<UAuthConflictException>();
    }

    [Fact]
    public async Task SaveAsync_WhenEntityBelongsToDifferentTenant_IsRejected()
    {
        await using var db = await CreateDatabaseAsync();

        var storeA = db.CreateStore(TenantA);
        var storeB = db.CreateStore(TenantB);

        var profile = CreateProfile(TenantB);
        await storeB.AddAsync(profile, ct: TestContext.Current.CancellationToken);

        var act = () => storeA.SaveAsync(
            profile,
            expectedVersion: 0);

        await act.Should()
            .ThrowAsync<UAuthConflictException>();
    }

    [Fact]
    public async Task QueryAsync_IsTenantIsolated()
    {
        await using var db = await CreateDatabaseAsync();

        var storeA = db.CreateStore(TenantA);
        var storeB = db.CreateStore(TenantB);

        await storeA.AddAsync(CreateProfile(TenantA), ct: TestContext.Current.CancellationToken);
        await storeB.AddAsync(CreateProfile(TenantB), ct: TestContext.Current.CancellationToken);

        var resultA = await storeA.QueryAsync(
            new UserProfileQuery(), ct: TestContext.Current.CancellationToken);

        var resultB = await storeB.QueryAsync(
            new UserProfileQuery(), ct: TestContext.Current.CancellationToken);

        resultA.Items.Should().ContainSingle();
        resultA.Items.Single().Tenant.Should().Be(TenantA);

        resultB.Items.Should().ContainSingle();
        resultB.Items.Single().Tenant.Should().Be(TenantB);
    }

    // ============================================================
    // GET ALL / GET BY USERS
    // ============================================================

    [Fact]
    public async Task GetAllProfilesByUserAsync_ReturnsActiveProfilesOnly()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var user = UserKey.New();

        var first = CreateProfile(
            TenantA,
            user,
            ProfileKey.Default);

        var secondaryKey = ProfileKey.Parse("work", null);

        var second = CreateProfile(
            TenantA,
            user,
            secondaryKey);

        await store.AddAsync(first, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(second, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new UserProfileKey(
                TenantA,
                user,
                secondaryKey),
            0,
            Now.AddHours(1), ct: TestContext.Current.CancellationToken);

        var result =
            await store.GetAllProfilesByUserAsync(user, ct: TestContext.Current.CancellationToken);

        result.Should().ContainSingle();
        result.Single().ProfileKey.Should().Be(ProfileKey.Default);
    }

    [Fact]
    public async Task GetAllProfilesByUserAsync_DoesNotReturnOtherUsersProfiles()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var userA = UserKey.New();
        var userB = UserKey.New();

        await store.AddAsync(CreateProfile(TenantA, userA), ct: TestContext.Current.CancellationToken);
        await store.AddAsync(CreateProfile(TenantA, userB), ct: TestContext.Current.CancellationToken);

        var result =
            await store.GetAllProfilesByUserAsync(userA, ct: TestContext.Current.CancellationToken);

        result.Should().ContainSingle();
        result.Single().UserKey.Should().Be(userA);
    }

    [Fact]
    public async Task GetByUsersAsync_ReturnsRequestedUsersForProfileKey()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var userA = UserKey.New();
        var userB = UserKey.New();
        var userC = UserKey.New();

        await store.AddAsync(CreateProfile(TenantA, userA), ct: TestContext.Current.CancellationToken);
        await store.AddAsync(CreateProfile(TenantA, userB), ct: TestContext.Current.CancellationToken);
        await store.AddAsync(CreateProfile(TenantA, userC), ct: TestContext.Current.CancellationToken);

        var result = await store.GetByUsersAsync(
            [userA, userB],
            ProfileKey.Default, ct: TestContext.Current.CancellationToken);

        result.Should().HaveCount(2);

        result.Select(x => x.UserKey)
            .Should()
            .BeEquivalentTo([userA, userB]);
    }

    [Fact]
    public async Task GetByUsersAsync_ExcludesDeletedProfiles()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var userA = UserKey.New();
        var userB = UserKey.New();

        var first = CreateProfile(TenantA, userA);
        var second = CreateProfile(TenantA, userB);

        await store.AddAsync(first, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(second, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new UserProfileKey(
                TenantA,
                userB,
                ProfileKey.Default),
            0,
            Now.AddHours(1), ct: TestContext.Current.CancellationToken);

        var result = await store.GetByUsersAsync(
            [userA, userB],
            ProfileKey.Default, ct: TestContext.Current.CancellationToken);

        result.Should().ContainSingle();
        result.Single().UserKey.Should().Be(userA);
    }

    // ============================================================
    // QUERY
    // ============================================================

    [Fact]
    public async Task QueryAsync_ByDefault_ExcludesDeleted()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var active = CreateProfile(TenantA);
        var deleted = CreateProfile(TenantA);

        await store.AddAsync(active, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(deleted, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new UserProfileKey(
                TenantA,
                deleted.UserKey,
                deleted.ProfileKey),
            0,
            Now.AddHours(1), ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new UserProfileQuery(), ct: TestContext.Current.CancellationToken);

        result.Items.Should().ContainSingle();
        result.Items.Single().Id.Should().Be(active.Id);
        result.TotalCount.Should().Be(1);
    }

    [Fact]
    public async Task QueryAsync_IncludeDeleted_ReturnsDeletedProfiles()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var active = CreateProfile(TenantA);
        var deleted = CreateProfile(TenantA);

        await store.AddAsync(active, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(deleted, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new UserProfileKey(
                TenantA,
                deleted.UserKey,
                deleted.ProfileKey),
            0,
            Now.AddHours(1), ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new UserProfileQuery
            {
                DeletionFilter = SoftDeleteFilter.IncludeDeleted
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Should().HaveCount(2);
        result.TotalCount.Should().Be(2);
        result.Items.Should().Contain(x =>
            x.Id == deleted.Id && x.IsDeleted);
    }

    [Fact]
    public async Task QueryAsync_ProfileKey_FiltersProfiles()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var workKey = ProfileKey.Parse("work", null);

        await store.AddAsync(
            CreateProfile(
                TenantA,
                profileKey: ProfileKey.Default), ct: TestContext.Current.CancellationToken);

        var work = CreateProfile(
            TenantA,
            profileKey: workKey);

        await store.AddAsync(work, ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new UserProfileQuery
            {
                ProfileKey = workKey
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Should().ContainSingle();
        result.Items.Single().Id.Should().Be(work.Id);
    }

    [Fact]
    public async Task QueryAsync_AppliesPagination()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        for (var i = 0; i < 5; i++)
        {
            await store.AddAsync(
                CreateProfile(
                    TenantA,
                    createdAt: Now.AddMinutes(i),
                    displayName: $"User {i}"), ct: TestContext.Current.CancellationToken);
        }

        var result = await store.QueryAsync(
            new UserProfileQuery
            {
                PageNumber = 2,
                PageSize = 2,
                SortBy = nameof(UserProfile.CreatedAt)
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Should().HaveCount(2);
        result.TotalCount.Should().Be(5);
        result.PageNumber.Should().Be(2);
        result.PageSize.Should().Be(2);

        result.Items[0].CreatedAt
            .Should().Be(Now.AddMinutes(2));

        result.Items[1].CreatedAt
            .Should().Be(Now.AddMinutes(3));
    }

    [Theory]
    [InlineData(nameof(UserProfile.DisplayName))]
    [InlineData(nameof(UserProfile.FirstName))]
    [InlineData(nameof(UserProfile.LastName))]
    public async Task QueryAsync_SortsStringFieldsAscending(
        string sortBy)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        await store.AddAsync(
            CreateProfile(
                TenantA,
                firstName: "Charlie",
                lastName: "Zulu",
                displayName: "Mike"), ct: TestContext.Current.CancellationToken);

        await store.AddAsync(
            CreateProfile(
                TenantA,
                firstName: "Alice",
                lastName: "Alpha",
                displayName: "Alpha"), ct: TestContext.Current.CancellationToken);

        await store.AddAsync(
            CreateProfile(
                TenantA,
                firstName: "Bob",
                lastName: "Mike",
                displayName: "Zulu"), ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new UserProfileQuery
            {
                SortBy = sortBy
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Should().HaveCount(3);

        switch (sortBy)
        {
            case nameof(UserProfile.FirstName):
                result.Items.Select(x => x.FirstName)
                    .Should()
                    .ContainInOrder("Alice", "Bob", "Charlie");
                break;

            case nameof(UserProfile.LastName):
                result.Items.Select(x => x.LastName)
                    .Should()
                    .ContainInOrder("Alpha", "Mike", "Zulu");
                break;

            case nameof(UserProfile.DisplayName):
                result.Items.Select(x => x.DisplayName)
                    .Should()
                    .ContainInOrder("Alpha", "Mike", "Zulu");
                break;
        }
    }

    [Fact]
    public async Task QueryAsync_SortsCreatedAtDescending()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        await store.AddAsync(
            CreateProfile(
                TenantA,
                createdAt: Now.AddMinutes(1)), ct: TestContext.Current.CancellationToken);

        await store.AddAsync(
            CreateProfile(
                TenantA,
                createdAt: Now.AddMinutes(3)), ct: TestContext.Current.CancellationToken);

        await store.AddAsync(
            CreateProfile(
                TenantA,
                createdAt: Now.AddMinutes(2)), ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new UserProfileQuery
            {
                SortBy = nameof(UserProfile.CreatedAt),
                Descending = true
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Select(x => x.CreatedAt)
            .Should()
            .ContainInOrder(
                Now.AddMinutes(3),
                Now.AddMinutes(2),
                Now.AddMinutes(1));
    }

    // ============================================================
    // CANCELLATION
    // ============================================================

    [Fact]
    public async Task GetAsync_WhenCancelled_Throws()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var act = () => store.GetAsync(
            new UserProfileKey(
                TenantA,
                UserKey.New(),
                ProfileKey.Default),
            cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task AddAsync_WhenCancelled_Throws()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var act = () => store.AddAsync(
            CreateProfile(TenantA),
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
            new UserProfileQuery(),
            cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task RestoreAsync_PreservesAllProfileFields()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var profile = CreateProfile(
            TenantA,
            profileKey: ProfileKey.Parse("work", null));

        var key = new UserProfileKey(
            TenantA,
            profile.UserKey,
            profile.ProfileKey);

        await store.AddAsync(profile, ct);

        var changedAt = Now.AddMinutes(10);

        profile.UpdateName(
            "Bob",
            "Example",
            "Bob Example",
            changedAt);

        profile.UpdatePersonalInfo(
            new DateOnly(1990, 5, 10),
            "male",
            "Profile biography",
            changedAt);

        profile.UpdateLocalization(
            "tr",
            "Europe/Istanbul",
            "tr-TR",
            changedAt);

        profile.UpdateMetadata(
            new Dictionary<string, string>
            {
                ["department"] = "engineering",
                ["region"] = "emea"
            },
            changedAt);

        await store.SaveAsync(profile, 0, ct);

        var deletedAt = Now.AddHours(1);
        var restoredAt = Now.AddHours(2);

        await store.DeleteAsync(key, 1, deletedAt, ct);

        var deleted = await store.GetAsync(key, ct);

        deleted.Should().NotBeNull();
        deleted!.IsDeleted.Should().BeTrue();
        deleted.DeletedAt.Should().Be(deletedAt);
        deleted.Version.Should().Be(2);

        (await store.GetAllProfilesByUserAsync(profile.UserKey, ct))
            .Should().BeEmpty();

        await store.RestoreAsync(key, 2, restoredAt, ct);

        var restored = await store.GetAsync(key, ct);

        restored.Should().NotBeNull();

        restored!.Id.Should().Be(profile.Id);
        restored.Tenant.Should().Be(TenantA);
        restored.UserKey.Should().Be(profile.UserKey);
        restored.ProfileKey.Should().Be(profile.ProfileKey);

        restored.FirstName.Should().Be("Bob");
        restored.LastName.Should().Be("Example");
        restored.DisplayName.Should().Be("Bob Example");

        restored.BirthDate.Should().Be(new DateOnly(1990, 5, 10));
        restored.Gender.Should().Be("male");
        restored.Bio.Should().Be("Profile biography");

        restored.Language.Should().Be("tr");
        restored.TimeZone.Should().Be("Europe/Istanbul");
        restored.Culture.Should().Be("tr-TR");

        restored.Metadata.Should().BeEquivalentTo(profile.Metadata);

        restored.IsDeleted.Should().BeFalse();
        restored.DeletedAt.Should().BeNull();
        restored.CreatedAt.Should().Be(Now);
        restored.UpdatedAt.Should().Be(restoredAt);
        restored.Version.Should().Be(3);

        var profiles = await store.GetAllProfilesByUserAsync(
            profile.UserKey, ct);

        profiles.Should().ContainSingle(x => x.Id == profile.Id);

        var batchProfiles = await store.GetByUsersAsync(
            [profile.UserKey],
            profile.ProfileKey,
            ct);

        batchProfiles.Should().ContainSingle(x => x.Id == profile.Id);
    }

    [Fact]
    public async Task AddAsync_WhenDeletedProfileReservesKey_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var original = CreateProfile(TenantA);

        var key = new UserProfileKey(
            TenantA,
            original.UserKey,
            original.ProfileKey);

        await store.AddAsync(original, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(key, 0, deletedAt, ct);

        var replacement = CreateProfile(
            TenantA,
            original.UserKey,
            original.ProfileKey,
            firstName: "Replacement");

        var act = () => store.AddAsync(replacement, ct);

        await act.Should()
            .ThrowAsync<UAuthConflictException>();

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().NotBeNull();
        persisted!.Id.Should().Be(original.Id);
        persisted.IsDeleted.Should().BeTrue();
        persisted.DeletedAt.Should().Be(deletedAt);
        persisted.FirstName.Should().Be(original.FirstName);
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task PurgeAsync_ReleasesProfileKeyReservation()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var original = CreateProfile(TenantA);

        var key = new UserProfileKey(
            TenantA,
            original.UserKey,
            original.ProfileKey);

        await store.AddAsync(original, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(key, 0, deletedAt, ct);

        await store.PurgeAsync(
            key,
            expectedVersion: 1,
            deletedBeforeOrAt: deletedAt,
            ct: ct);

        (await store.GetAsync(key, ct))
            .Should().BeNull();

        (await store.ExistsAsync(key, ct))
            .Should().BeFalse();

        var result = await store.QueryAsync(
            new UserProfileQuery
            {
                UserKey = original.UserKey,
                DeletionFilter = SoftDeleteFilter.IncludeDeleted
            },
            ct);

        result.Items.Should().BeEmpty();
        result.TotalCount.Should().Be(0);

        var replacement = CreateProfile(
            TenantA,
            original.UserKey,
            original.ProfileKey,
            createdAt: Now.AddHours(2),
            firstName: "Replacement");

        await store.AddAsync(replacement, ct);

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().NotBeNull();
        persisted!.Id.Should().Be(replacement.Id);
        persisted.Id.Should().NotBe(original.Id);
        persisted.FirstName.Should().Be("Replacement");
        persisted.IsDeleted.Should().BeFalse();
        persisted.DeletedAt.Should().BeNull();
        persisted.Version.Should().Be(0);
    }

    [Theory]
    [InlineData(false, "entity_not_deleted")]
    [InlineData(true, "purge_minimum_deletion_age_not_met")]
    public async Task PurgeAsync_WhenLifecycleRequirementsAreNotMet_ThrowsConflict(bool softDelete, string expectedCode)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var profile = CreateProfile(TenantA);

        var key = new UserProfileKey(
            TenantA,
            profile.UserKey,
            profile.ProfileKey);

        await store.AddAsync(profile, ct);

        var deletedAt = Now.AddHours(1);

        if (softDelete)
        {
            await store.DeleteAsync(key, 0, deletedAt, ct);
        }

        var expectedVersion = softDelete ? 1 : 0;

        var act = () => store.PurgeAsync(
            key,
            expectedVersion,
            deletedBeforeOrAt: deletedAt.AddTicks(-1),
            ct: ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should().Be(expectedCode);

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().NotBeNull();
        persisted!.Id.Should().Be(profile.Id);
        persisted.IsDeleted.Should().Be(softDelete);
        persisted.Version.Should().Be(expectedVersion);

        persisted.DeletedAt.Should().Be(softDelete ? deletedAt : (DateTimeOffset?)null);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenVersionIsStale_ThrowsConcurrency(
    bool purge)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var profile = CreateProfile(TenantA);

        var key = new UserProfileKey(
            TenantA,
            profile.UserKey,
            profile.ProfileKey);

        await store.AddAsync(profile, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(key, 0, deletedAt, ct);

        Func<Task> act = () => purge
            ? store.PurgeAsync(key, 0, deletedAt, ct)
            : store.RestoreAsync(key, 0, Now.AddHours(2), ct);

        await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeTrue();
        persisted.DeletedAt.Should().Be(deletedAt);
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task DeleteAndRestore_WhenRepeated_PreserveVersionsAndTimestamps()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var profile = CreateProfile(TenantA);

        var key = new UserProfileKey(
            TenantA,
            profile.UserKey,
            profile.ProfileKey);

        await store.AddAsync(profile, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(key, 0, deletedAt, ct);

        await store.DeleteAsync(
            key, 1, Now.AddHours(2), ct);

        var deleted = await store.GetAsync(key, ct);

        deleted.Should().NotBeNull();
        deleted!.IsDeleted.Should().BeTrue();
        deleted.DeletedAt.Should().Be(deletedAt);
        deleted.UpdatedAt.Should().Be(deletedAt);
        deleted.Version.Should().Be(1);

        var restoredAt = Now.AddHours(3);

        await store.RestoreAsync(key, 1, restoredAt, ct);

        await store.RestoreAsync(
            key, 2, Now.AddHours(4), ct);

        var restored = await store.GetAsync(key, ct);

        restored.Should().NotBeNull();
        restored!.IsDeleted.Should().BeFalse();
        restored.DeletedAt.Should().BeNull();
        restored.UpdatedAt.Should().Be(restoredAt);
        restored.Version.Should().Be(2);
    }

    [Fact]
    public async Task AddAsync_WhenEntityIsDeleted_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var profile = CreateProfile(TenantA);

        var key = new UserProfileKey(
            TenantA,
            profile.UserKey,
            profile.ProfileKey);

        profile.MarkDeleted(Now.AddHours(1));

        var act = () => store.AddAsync(profile, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should()
            .Be("cannot_add_deleted_entity");

        (await store.GetAsync(key, ct))
            .Should().BeNull();
    }

    [Theory]
    [InlineData(false, "invalid_lifecycle_transition")]
    [InlineData(true, "cannot_update_deleted_entity")]
    public async Task SaveAsync_WhenLifecycleInvariantIsViolated_ThrowsConflict(
    bool softDelete,
    string expectedCode)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var profile = CreateProfile(TenantA);

        var key = new UserProfileKey(
            TenantA,
            profile.UserKey,
            profile.ProfileKey);

        await store.AddAsync(profile, ct);

        var deletedAt = Now.AddHours(1);

        if (softDelete)
        {
            await store.DeleteAsync(key, 0, deletedAt, ct);
        }

        var entity = await store.GetAsync(key, ct);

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

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().Be(softDelete);
        persisted.Version.Should().Be(expectedVersion);

        persisted.DeletedAt.Should().Be(
            softDelete ? deletedAt : (DateTimeOffset?)null);
    }

    [Fact]
    public async Task SaveAsync_WhenProfileIsDeleted_RejectsFieldChanges()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var profile = CreateProfile(TenantA);

        var key = new UserProfileKey(
            TenantA,
            profile.UserKey,
            profile.ProfileKey);

        await store.AddAsync(profile, ct);

        var snapshot = await store.GetAsync(key, ct);

        snapshot.Should().NotBeNull();

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(key, 0, deletedAt, ct);

        // The snapshot was obtained before deletion.
        snapshot!.UpdateName(
            "Unauthorized",
            "Change",
            "Unauthorized Change",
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

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeTrue();
        persisted.FirstName.Should().Be(profile.FirstName);
        persisted.LastName.Should().Be(profile.LastName);
        persisted.DisplayName.Should().Be(profile.DisplayName);
        persisted.DeletedAt.Should().Be(deletedAt);
        persisted.UpdatedAt.Should().Be(deletedAt);
        persisted.Version.Should().Be(1);
    }

    [Theory]
    [InlineData(SoftDeleteFilter.ExcludeDeleted)]
    [InlineData(SoftDeleteFilter.IncludeDeleted)]
    [InlineData(SoftDeleteFilter.OnlyDeleted)]
    public async Task QueryAsync_CombinesUserKeyAndDeletionFilter(
    SoftDeleteFilter filter)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var user = UserKey.New();

        var active = CreateProfile(
            TenantA,
            user,
            ProfileKey.Default);

        var deleted = CreateProfile(
            TenantA,
            user,
            ProfileKey.Parse("work", null));

        var restored = CreateProfile(
            TenantA,
            user,
            ProfileKey.Parse("personal", null));

        var otherUser = CreateProfile(TenantA);

        await store.AddAsync(active, ct);
        await store.AddAsync(deleted, ct);
        await store.AddAsync(restored, ct);
        await store.AddAsync(otherUser, ct);

        await store.DeleteAsync(
            new UserProfileKey(
                TenantA, user, deleted.ProfileKey),
            0, Now.AddHours(1), ct);

        var restoredKey = new UserProfileKey(
            TenantA, user, restored.ProfileKey);

        await store.DeleteAsync(
            restoredKey, 0, Now.AddHours(1), ct);

        await store.RestoreAsync(
            restoredKey, 1, Now.AddHours(2), ct);

        await store.DeleteAsync(
            new UserProfileKey(
                TenantA,
                otherUser.UserKey,
                otherUser.ProfileKey),
            0, Now.AddHours(1), ct);

        var result = await store.QueryAsync(
            new UserProfileQuery
            {
                UserKey = user,
                DeletionFilter = filter
            },
            ct);

        var expected = filter switch
        {
            SoftDeleteFilter.ExcludeDeleted =>
                new[] { active.Id, restored.Id },

            SoftDeleteFilter.IncludeDeleted =>
                new[] { active.Id, deleted.Id, restored.Id },

            SoftDeleteFilter.OnlyDeleted =>
                new[] { deleted.Id },

            _ => throw new ArgumentOutOfRangeException(nameof(filter))
        };

        result.TotalCount.Should().Be(expected.Length);

        result.Items.Select(x => x.Id)
            .Should().BeEquivalentTo(expected);

        result.Items.Should()
            .OnlyContain(x => x.UserKey == user);
    }

    [Theory]
    [InlineData("delete")]
    [InlineData("restore")]
    [InlineData("purge")]
    public async Task LifecycleOperation_WhenTenantDoesNotMatch_ThrowsConflict(string operation)
    {
        await using var db = await CreateDatabaseAsync();

        var storeA = db.CreateStore(TenantA);
        var storeB = db.CreateStore(TenantB);

        var ct = TestContext.Current.CancellationToken;

        var profile = CreateProfile(TenantB);

        var key = new UserProfileKey(
            TenantB,
            profile.UserKey,
            profile.ProfileKey);

        await storeB.AddAsync(profile, ct);

        var deletedAt = Now.AddHours(1);

        await storeB.DeleteAsync(key, 0, deletedAt, ct);

        Func<Task> act = operation switch
        {
            "delete" => () => storeA.DeleteAsync(
                key, 1, Now.AddHours(2), ct),

            "restore" => () => storeA.RestoreAsync(
                key, 1, Now.AddHours(2), ct),

            "purge" => () => storeA.PurgeAsync(
                key, 1, deletedAt, ct),

            _ => throw new ArgumentOutOfRangeException(nameof(operation))
        };

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should().Be("tenant_mismatch");

        var persisted = await storeB.GetAsync(key, ct);

        persisted.Should().NotBeNull();
        persisted!.Id.Should().Be(profile.Id);
        persisted.IsDeleted.Should().BeTrue();
        persisted.DeletedAt.Should().Be(deletedAt);
        persisted.Version.Should().Be(1);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenCancelled_DoesNotModifyProfile(bool purge)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var profile = CreateProfile(TenantA);

        var key = new UserProfileKey(
            TenantA,
            profile.UserKey,
            profile.ProfileKey);

        await store.AddAsync(profile, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(key, 0, deletedAt, ct);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Func<Task> act = () => purge
            ? store.PurgeAsync(key, 1, deletedAt, cts.Token)
            : store.RestoreAsync(key, 1, Now.AddHours(2), cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeTrue();
        persisted.DeletedAt.Should().Be(deletedAt);
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task PurgeByUserAsync_RemovesAllOwnedProfilesAndPreservesOtherScopes()
    {
        await using var db = await CreateDatabaseAsync();

        var storeA = db.CreateStore(TenantA);
        var storeB = db.CreateStore(TenantB);

        var ct = TestContext.Current.CancellationToken;

        var user = UserKey.New();

        var active = CreateProfile(
            TenantA,
            user,
            ProfileKey.Default);

        var deleted = CreateProfile(
            TenantA,
            user,
            ProfileKey.Parse("work", null));

        var otherUser = CreateProfile(TenantA);

        var otherTenant = CreateProfile(
            TenantB,
            user,
            ProfileKey.Default);

        await storeA.AddAsync(active, ct);
        await storeA.AddAsync(deleted, ct);
        await storeA.AddAsync(otherUser, ct);
        await storeB.AddAsync(otherTenant, ct);

        var activeKey = new UserProfileKey(
            TenantA, user, active.ProfileKey);

        var deletedKey = new UserProfileKey(
            TenantA, user, deleted.ProfileKey);

        await storeA.DeleteAsync(
            deletedKey, 0, Now.AddHours(1), ct);

        await storeA.PurgeByUserAsync(user, ct);

        (await storeA.GetAsync(activeKey, ct))
            .Should().BeNull();

        (await storeA.GetAsync(deletedKey, ct))
            .Should().BeNull();

        var result = await storeA.QueryAsync(
            new UserProfileQuery
            {
                UserKey = user,
                DeletionFilter = SoftDeleteFilter.IncludeDeleted
            },
            ct);

        result.Items.Should().BeEmpty();
        result.TotalCount.Should().Be(0);

        var unaffectedUser = await storeA.GetAsync(
            new UserProfileKey(
                TenantA,
                otherUser.UserKey,
                otherUser.ProfileKey),
            ct);

        var unaffectedTenant = await storeB.GetAsync(
            new UserProfileKey(
                TenantB,
                otherTenant.UserKey,
                otherTenant.ProfileKey),
            ct);

        unaffectedUser.Should().NotBeNull();
        unaffectedUser!.Id.Should().Be(otherUser.Id);
        unaffectedUser.IsDeleted.Should().BeFalse();
        unaffectedUser.Version.Should().Be(0);

        unaffectedTenant.Should().NotBeNull();
        unaffectedTenant!.Id.Should().Be(otherTenant.Id);
        unaffectedTenant.IsDeleted.Should().BeFalse();
        unaffectedTenant.Version.Should().Be(0);
    }

    [Theory]
    [InlineData("name")]
    [InlineData("personal")]
    [InlineData("localization")]
    [InlineData("metadata")]
    public void DeletedProfile_RejectsFieldMutations(string operation)
    {
        var profile = CreateProfile(TenantA);

        var deletedAt = Now.AddHours(1);
        var changedAt = Now.AddHours(2);

        profile.MarkDeleted(deletedAt);

        var original = profile.Snapshot();

        Action act = operation switch
        {
            "name" => () => profile.UpdateName(
                "Changed",
                "Name",
                "Changed Name",
                changedAt),

            "personal" => () => profile.UpdatePersonalInfo(
                new DateOnly(1990, 5, 10),
                "male",
                "Changed bio",
                changedAt),

            "localization" => () => profile.UpdateLocalization(
                "tr",
                "Europe/Istanbul",
                "tr-TR",
                changedAt),

            "metadata" => () => profile.UpdateMetadata(
                new Dictionary<string, string>
                {
                    ["department"] = "engineering"
                },
                changedAt),

            _ => throw new ArgumentOutOfRangeException(nameof(operation))
        };

        var exception = act.Should()
            .Throw<UAuthConflictException>();

        exception.Which.Code.Should().Be("profile_deleted");

        profile.Should().BeEquivalentTo(original);
    }
}
