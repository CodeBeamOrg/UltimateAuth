
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Users.Contracts;
using AwesomeAssertions;

namespace CodeBeam.UltimateAuth.Tests.Unit.Users.Contracts;

public abstract class UserSummaryQueryStoreContractTests
{
    protected abstract Task<IUserSummaryQueryStoreTestDatabase>
        CreateDatabaseAsync();

    protected static readonly TenantKey TenantA =
        TenantKey.FromExternal("tenant-a");

    protected static readonly TenantKey TenantB =
        TenantKey.FromExternal("tenant-b");

    protected static readonly DateTimeOffset Now =
        new(2026, 1, 15, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task QueryAsync_WhenEmpty_ReturnsEmptyPage()
    {
        await using var db = await CreateDatabaseAsync();

        var store = db.CreateStore(TenantA);

        var result = await store.QueryAsync(new UserQuery(), ct: TestContext.Current.CancellationToken);

        result.Items.Should().BeEmpty();
        result.TotalCount.Should().Be(0);
        result.HasNext.Should().BeFalse();
    }

    [Fact]
    public async Task QueryAsync_IsTenantIsolated()
    {
        await using var db = await CreateDatabaseAsync();

        var sharedKey = UserKey.New();

        await db.SeedAsync(TenantA,
        [
            CreateUser(sharedKey, "Tenant A User")
        ]);

        await db.SeedAsync(TenantB,
        [
            CreateUser(sharedKey, "Tenant B User")
        ]);

        var resultA = await db.CreateStore(TenantA)
            .QueryAsync(new UserQuery(), ct: TestContext.Current.CancellationToken);

        var resultB = await db.CreateStore(TenantB)
            .QueryAsync(new UserQuery(), ct: TestContext.Current.CancellationToken);

        resultA.TotalCount.Should().Be(1);
        resultB.TotalCount.Should().Be(1);

        resultA.Items.Single().DisplayName
            .Should().Be("Tenant A User");

        resultB.Items.Single().DisplayName
            .Should().Be("Tenant B User");
    }

    [Fact]
    public async Task QueryAsync_With1501Users_ReturnsCorrectLastPage()
    {
        await using var db = await CreateDatabaseAsync();

        var users = Enumerable.Range(1, 1501)
            .Select(i => CreateUser(
                UserKey.New(),
                $"User {i:D4}",
                Now.AddSeconds(i)))
            .ToArray();

        await db.SeedAsync(TenantA, users);

        var result = await db.CreateStore(TenantA)
            .QueryAsync(new UserQuery
            {
                PageNumber = 7,
                PageSize = 250
            }, ct: TestContext.Current.CancellationToken);

        result.TotalCount.Should().Be(1501);
        result.Items.Should().ContainSingle();
        result.Items[0].UserKey.Should().Be(users[1500].UserKey);
        result.HasNext.Should().BeFalse();
    }

    [Fact]
    public async Task QueryAsync_SearchesBeyondFirst1000Users()
    {
        await using var db = await CreateDatabaseAsync();

        var users = Enumerable.Range(1, 1501)
            .Select(i => CreateUser(
                UserKey.New(),
                $"User {i:D4}",
                Now.AddSeconds(i)) with
            {
                Email = i == 1501
                        ? "target@example.com"
                        : $"user{i}@example.com"
            })
            .ToArray();

        await db.SeedAsync(TenantA, users);

        var result = await db.CreateStore(TenantA)
            .QueryAsync(new UserQuery
            {
                Search = "target@example.com",
                PageSize = 50
            }, ct: TestContext.Current.CancellationToken);

        result.TotalCount.Should().Be(1);
        result.Items.Should().ContainSingle();
        result.Items[0].UserKey.Should().Be(users[1500].UserKey);
    }


    [Theory]
    [InlineData("display")]
    [InlineData("USERNAME")]
    [InlineData("EXAMPLE.COM")]
    [InlineData("555123")]
    public async Task QueryAsync_SearchesSupportedFields(
        string search)
    {
        await using var db = await CreateDatabaseAsync();

        var target = new UserSummarySeed
        {
            UserKey = UserKey.New(),
            CreatedAt = Now,
            Status = UserStatus.Active,
            DisplayName = "Target Display",
            UserName = "targetusername",
            Email = "target@example.com",
            Phone = "5551234567"
        };

        await db.SeedAsync(TenantA, [target]);

        var result = await db.CreateStore(TenantA)
            .QueryAsync(new UserQuery { Search = search }, ct: TestContext.Current.CancellationToken);

        result.TotalCount.Should().Be(1);
        result.Items.Should().ContainSingle();
        result.Items[0].UserKey.Should().Be(target.UserKey);
    }

    [Fact]
    public async Task QueryAsync_SearchWithNoMatches_ReturnsEmpty()
    {
        await using var db = await CreateDatabaseAsync();

        await db.SeedAsync(TenantA,
        [
            CreateUser(UserKey.New(), "Alice"),
        CreateUser(UserKey.New(), "Bob")
        ]);

        var result = await db.CreateStore(TenantA)
            .QueryAsync(new UserQuery
            {
                Search = "does-not-exist"
            }, ct: TestContext.Current.CancellationToken);

        result.TotalCount.Should().Be(0);
        result.Items.Should().BeEmpty();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task QueryAsync_EmptySearchDoesNotFilter(
        string? search)
    {
        await using var db = await CreateDatabaseAsync();

        await db.SeedAsync(TenantA,
        [
            CreateUser(UserKey.New(), "Alice"),
        CreateUser(UserKey.New(), "Bob")
        ]);

        var result = await db.CreateStore(TenantA)
            .QueryAsync(new UserQuery { Search = search }, ct: TestContext.Current.CancellationToken);

        result.TotalCount.Should().Be(2);
    }


    [Fact]
    public async Task QueryAsync_PaginationHasNoMissingOrDuplicateUsers()
    {
        await using var db = await CreateDatabaseAsync();

        var users = Enumerable.Range(1, 105)
            .Select(i => CreateUser(
                UserKey.New(),
                $"User {i:D3}",
                Now))
            .ToArray();

        await db.SeedAsync(TenantA, users);

        var store = db.CreateStore(TenantA);
        var collected = new List<UserKey>();

        for (var page = 1; page <= 11; page++)
        {
            var result = await store.QueryAsync(new UserQuery
            {
                PageNumber = page,
                PageSize = 10
            }, ct: TestContext.Current.CancellationToken);

            result.TotalCount.Should().Be(105);
            collected.AddRange(result.Items.Select(x => x.UserKey));
        }

        collected.Should().HaveCount(105);
        collected.Distinct().Should().HaveCount(105);

        collected.Should().BeEquivalentTo(
            users.Select(x => x.UserKey));
    }

    [Fact]
    public async Task QueryAsync_PageBeyondLast_ReturnsEmptyButCorrectTotal()
    {
        await using var db = await CreateDatabaseAsync();

        var users = Enumerable.Range(1, 15)
            .Select(i => CreateUser(
                UserKey.New(), $"User {i}"))
            .ToArray();

        await db.SeedAsync(TenantA, users);

        var result = await db.CreateStore(TenantA)
            .QueryAsync(new UserQuery
            {
                PageNumber = 10,
                PageSize = 10
            }, ct: TestContext.Current.CancellationToken);

        result.TotalCount.Should().Be(15);
        result.Items.Should().BeEmpty();
        result.HasNext.Should().BeFalse();
    }

    [Fact]
    public async Task QueryAsync_ExtremePageNumber_DoesNotOverflow()
    {
        await using var db = await CreateDatabaseAsync();

        await db.SeedAsync(TenantA,
        [
            CreateUser(UserKey.New(), "Alice")
        ]);

        var result = await db.CreateStore(TenantA)
            .QueryAsync(new UserQuery
            {
                PageNumber = int.MaxValue,
                PageSize = 1000
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Should().BeEmpty();
        result.TotalCount.Should().Be(1);
        result.HasNext.Should().BeFalse();
    }


    [Fact]
    public async Task QueryAsync_FiltersByStatus()
    {
        await using var db = await CreateDatabaseAsync();

        var active = CreateUser(
            UserKey.New(), "Active User");

        var other = CreateUser(
            UserKey.New(), "Other User") with
        {
            Status = UserStatus.Suspended
        };

        await db.SeedAsync(TenantA, [active, other]);

        var result = await db.CreateStore(TenantA)
            .QueryAsync(new UserQuery
            {
                Status = UserStatus.Active
            }, ct: TestContext.Current.CancellationToken);

        result.TotalCount.Should().Be(1);
        result.Items.Single().UserKey.Should().Be(active.UserKey);
    }

    [Fact]
    public async Task QueryAsync_ExcludesDeletedUsersByDefault()
    {
        await using var db = await CreateDatabaseAsync();

        var active = CreateUser(
            UserKey.New(), "Active");

        var deleted = CreateUser(
            UserKey.New(), "Deleted") with
        {
            IsDeleted = true
        };

        await db.SeedAsync(TenantA, [active, deleted]);

        var store = db.CreateStore(TenantA);

        var normal = await store.QueryAsync(new UserQuery(), ct: TestContext.Current.CancellationToken);
        var includingDeleted = await store.QueryAsync(
            new UserQuery { DeletionFilter = SoftDeleteFilter.IncludeDeleted }, ct: TestContext.Current.CancellationToken);

        normal.TotalCount.Should().Be(1);
        normal.Items.Single().UserKey.Should().Be(active.UserKey);

        includingDeleted.TotalCount.Should().Be(2);
    }

    [Fact]
    public async Task QueryAsync_UserWithoutProfileIsStillReturned()
    {
        await using var db = await CreateDatabaseAsync();

        var user = CreateUser(
            UserKey.New(), "Not Persisted") with
        {
            HasProfile = false
        };

        await db.SeedAsync(TenantA, [user]);

        var result = await db.CreateStore(TenantA)
            .QueryAsync(new UserQuery(), ct: TestContext.Current.CancellationToken);

        result.Items.Should().ContainSingle();
        result.Items[0].UserKey.Should().Be(user.UserKey);
        result.Items[0].DisplayName.Should().BeNull();
    }


    [Fact]
    public async Task QueryAsync_UsesRequestedProfileKey()
    {
        await using var db = await CreateDatabaseAsync();

        var userKey = UserKey.New();
        var customProfile = ProfileKey.Parse("business", null);

        await db.SeedAsync(TenantA,
        [
            CreateUser(userKey, "Business Profile") with
        {
            ProfileKey = customProfile
        }
        ]);

        var store = db.CreateStore(TenantA);

        var defaultResult = await store.QueryAsync(
            new UserQuery(), ct: TestContext.Current.CancellationToken);

        var businessResult = await store.QueryAsync(
            new UserQuery
            {
                ProfileKey = customProfile
            }, ct: TestContext.Current.CancellationToken);

        defaultResult.TotalCount.Should().Be(1);
        defaultResult.Items.Single().DisplayName.Should().BeNull();

        businessResult.TotalCount.Should().Be(1);
        businessResult.Items.Single().DisplayName
            .Should().Be("Business Profile");
    }

    [Theory]
    [InlineData("%")]
    [InlineData("_")]
    public async Task QueryAsync_SearchTreatsSqlWildcardsLiterally(
        string search)
    {
        await using var db = await CreateDatabaseAsync();

        var target = CreateUser(
            UserKey.New(), $"Name{search}Value");

        var other = CreateUser(
            UserKey.New(), "NameWithoutWildcard");

        await db.SeedAsync(TenantA, [target, other]);

        var result = await db.CreateStore(TenantA)
            .QueryAsync(new UserQuery
            {
                Search = search
            }, ct: TestContext.Current.CancellationToken);

        result.TotalCount.Should().Be(1);
        result.Items.Single().UserKey.Should().Be(target.UserKey);
    }

    [Fact]
    public async Task QueryAsync_WhenCancelled_Throws()
    {
        await using var db = await CreateDatabaseAsync();

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var store = db.CreateStore(TenantA);

        var act = () => store.QueryAsync(
            new UserQuery(),
            cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();
    }


    [Fact]
    public async Task QueryAsync_SearchesByExactUserKey()
    {
        await using var db = await CreateDatabaseAsync();

        var key = UserKey.FromString("specific-user-key-12345");

        await db.SeedAsync(TenantA,
        [
            CreateUser(key, "Target User"),
        CreateUser(UserKey.New(), "Other User")
        ]);

        var result = await db.CreateStore(TenantA)
            .QueryAsync(new UserQuery
            {
                Search = key.Value
            }, ct: TestContext.Current.CancellationToken);

        result.TotalCount.Should().Be(1);
        result.Items.Single().UserKey.Should().Be(key);
    }

    [Fact]
    public async Task QueryAsync_DoesNotMatchPartialUserKey()
    {
        await using var db = await CreateDatabaseAsync();

        var key = UserKey.FromString("specific-user-key-12345");

        await db.SeedAsync(TenantA,
        [
            CreateUser(key, "Target User")
        ]);

        var result = await db.CreateStore(TenantA)
            .QueryAsync(new UserQuery
            {
                Search = "user-key-12345"
            }, ct: TestContext.Current.CancellationToken);

        result.TotalCount.Should().Be(0);
        result.Items.Should().BeEmpty();
    }

    [Fact]
    public async Task GetByKeysAsync_WhenEmpty_ReturnsEmpty()
    {
        await using var db = await CreateDatabaseAsync();

        var result = await db.CreateStore(TenantA)
            .GetByKeysAsync(Array.Empty<UserKey>(), ct: TestContext.Current.CancellationToken);

        result.Should().BeEmpty();
    }

    [Fact]
    public async Task GetByKeysAsync_WhenKeysAreDuplicated_ReturnsEachUserOnce()
    {
        await using var db = await CreateDatabaseAsync();

        var first = UserKey.New();
        var second = UserKey.New();

        await db.SeedAsync(TenantA,
        [
            CreateUser(first, "Alice"),
        CreateUser(second, "Bob")
        ]);

        var result = await db.CreateStore(TenantA)
            .GetByKeysAsync([first, first, second, second], ct: TestContext.Current.CancellationToken);

        result.Should().HaveCount(2);

        result.Select(x => x.UserKey)
            .Should().BeEquivalentTo([first, second]);
    }

    [Fact]
    public async Task GetByKeysAsync_WhenSomeKeysDoNotExist_ReturnsOnlyExistingUsers()
    {
        await using var db = await CreateDatabaseAsync();

        var existing = UserKey.New();
        var missing = UserKey.New();

        await db.SeedAsync(TenantA,
        [
            CreateUser(existing, "Existing User")
        ]);

        var result = await db.CreateStore(TenantA)
            .GetByKeysAsync([existing, missing], ct: TestContext.Current.CancellationToken);

        result.Should().ContainSingle();

        result[0].UserKey.Should().Be(existing);
        result[0].DisplayName.Should().Be("Existing User");
    }

    [Fact]
    public async Task GetByKeysAsync_ExcludesDeletedUsers()
    {
        await using var db = await CreateDatabaseAsync();

        var active = UserKey.New();
        var deleted = UserKey.New();

        await db.SeedAsync(TenantA,
        [
            CreateUser(active, "Active"),
        CreateUser(deleted, "Deleted") with
        {
            IsDeleted = true
        }
        ]);

        var result = await db.CreateStore(TenantA)
            .GetByKeysAsync([active, deleted], ct: TestContext.Current.CancellationToken);

        result.Should().ContainSingle();

        result[0].UserKey.Should().Be(active);
    }

    [Fact]
    public async Task GetByKeysAsync_IsTenantIsolated()
    {
        await using var db = await CreateDatabaseAsync();

        var sharedKey = UserKey.New();
        var tenantAOnly = UserKey.New();
        var tenantBOnly = UserKey.New();

        await db.SeedAsync(TenantA,
        [
            CreateUser(sharedKey, "Tenant A Shared"),
        CreateUser(tenantAOnly, "Tenant A Only")
        ]);

        await db.SeedAsync(TenantB,
        [
            CreateUser(sharedKey, "Tenant B Shared"),
        CreateUser(tenantBOnly, "Tenant B Only")
        ]);

        var requested = new[]
        {
        sharedKey,
        tenantAOnly,
        tenantBOnly
    };

        var resultA = await db.CreateStore(TenantA)
            .GetByKeysAsync(requested, ct: TestContext.Current.CancellationToken);

        var resultB = await db.CreateStore(TenantB)
            .GetByKeysAsync(requested, ct: TestContext.Current.CancellationToken);

        resultA.Should().HaveCount(2);
        resultB.Should().HaveCount(2);

        resultA.Select(x => x.UserKey)
            .Should().BeEquivalentTo([sharedKey, tenantAOnly]);

        resultB.Select(x => x.UserKey)
            .Should().BeEquivalentTo([sharedKey, tenantBOnly]);

        resultA.Single(x => x.UserKey == sharedKey)
            .DisplayName.Should().Be("Tenant A Shared");

        resultB.Single(x => x.UserKey == sharedKey)
            .DisplayName.Should().Be("Tenant B Shared");
    }

    [Fact]
    public async Task GetByKeysAsync_ReturnsCompleteUserSummary()
    {
        await using var db = await CreateDatabaseAsync();

        var key = UserKey.New();

        await db.SeedAsync(TenantA,
        [
            new UserSummarySeed
        {
            UserKey = key,
            CreatedAt = Now,
            Status = UserStatus.Active,
            DisplayName = "John Doe",
            UserName = "johndoe",
            Email = "john@example.com",
            Phone = "5551234567"
        }
        ]);

        var result = await db.CreateStore(TenantA)
            .GetByKeysAsync([key], ct: TestContext.Current.CancellationToken);

        var user = result.Should().ContainSingle().Subject;

        user.UserKey.Should().Be(key);
        user.DisplayName.Should().Be("John Doe");
        user.UserName.Should().Be("johndoe");
        user.PrimaryEmail.Should().Be("john@example.com");
        user.PrimaryPhone.Should().Be("5551234567");
        user.Status.Should().Be(UserStatus.Active);
        user.CreatedAt.Should().Be(Now);
    }

    [Fact]
    public async Task GetByKeysAsync_WhenProfileDoesNotExist_ReturnsUserWithoutDisplayName()
    {
        await using var db = await CreateDatabaseAsync();

        var key = UserKey.New();

        await db.SeedAsync(TenantA,
        [
            CreateUser(key, "Not Persisted") with
        {
            HasProfile = false
        }
        ]);

        var result = await db.CreateStore(TenantA)
            .GetByKeysAsync([key], ct: TestContext.Current.CancellationToken);

        result.Should().ContainSingle();

        result[0].UserKey.Should().Be(key);
        result[0].DisplayName.Should().BeNull();
    }

    [Fact]
    public async Task GetByKeysAsync_UsesDefaultProfileOnly()
    {
        await using var db = await CreateDatabaseAsync();

        var key = UserKey.New();

        var customProfile = ProfileKey.Parse("business", null);

        await db.SeedAsync(TenantA,
        [
            CreateUser(key, "Business Display") with
        {
            ProfileKey = customProfile
        }
        ]);

        var result = await db.CreateStore(TenantA)
            .GetByKeysAsync([key], ct: TestContext.Current.CancellationToken);

        result.Should().ContainSingle();
        result[0].DisplayName.Should().BeNull();
    }

    [Fact]
    public async Task GetByKeysAsync_With250Keys_ReturnsAllUsers()
    {
        await using var db = await CreateDatabaseAsync();

        var users = Enumerable.Range(1, 250)
            .Select(i => CreateUser(
                UserKey.New(),
                $"User {i:D3}",
                Now.AddSeconds(i)))
            .ToArray();

        await db.SeedAsync(TenantA, users);

        var keys = users
            .Select(x => x.UserKey)
            .ToArray();

        var result = await db.CreateStore(TenantA)
            .GetByKeysAsync(keys, ct: TestContext.Current.CancellationToken);

        result.Should().HaveCount(250);

        result.Select(x => x.UserKey)
            .Should().BeEquivalentTo(keys);
    }

    [Fact]
    public async Task GetByKeysAsync_FindsUsersBeyondFirstLifecyclePage()
    {
        await using var db = await CreateDatabaseAsync();

        var users = Enumerable.Range(1, 1001)
            .Select(i => CreateUser(
                UserKey.New(),
                $"User {i:D4}",
                Now.AddSeconds(i)))
            .ToArray();

        await db.SeedAsync(TenantA, users);

        var requested = new[]
        {
        users[0].UserKey,
        users[500].UserKey,
        users[1000].UserKey
    };

        var result = await db.CreateStore(TenantA)
            .GetByKeysAsync(requested, ct: TestContext.Current.CancellationToken);

        result.Should().HaveCount(3);

        result.Select(x => x.UserKey)
            .Should().BeEquivalentTo(requested);
    }

    [Fact]
    public async Task GetByKeysAsync_WhenCancelled_Throws()
    {
        await using var db = await CreateDatabaseAsync();

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var store = db.CreateStore(TenantA);

        var act = () => store.GetByKeysAsync(
            [UserKey.New()],
            cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();
    }


    private static UserSummarySeed CreateUser(
        UserKey key,
        string displayName,
        DateTimeOffset? createdAt = null)
    {
        return new UserSummarySeed
        {
            UserKey = key,
            DisplayName = displayName,
            CreatedAt = createdAt ?? Now
        };
    }
}
