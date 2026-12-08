using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.Reference;
using AwesomeAssertions;

namespace CodeBeam.UltimateAuth.Tests.Unit.Users.Contracts;

public abstract class UserLifecycleStoreContractTests
{
    protected abstract Task<IUserLifecycleStoreTestDatabase> CreateDatabaseAsync();

    protected static readonly TenantKey TenantA = TenantKey.FromExternal("tenant-a");
    protected static readonly TenantKey TenantB = TenantKey.FromExternal("tenant-b");
    protected static readonly DateTimeOffset Now = new(2026, 1, 15, 12, 0, 0, TimeSpan.Zero);

    protected static UserLifecycle CreateLifecycle(TenantKey tenant, UserKey? userKey = null, DateTimeOffset? createdAt = null)
    {
        return UserLifecycle.Create(tenant, userKey ?? UserKey.New(), createdAt ?? Now);
    }

    // ============================================================
    // ADD / GET / EXISTS
    // ============================================================

    [Fact]
    public async Task AddAsync_PersistsLifecycle()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var lifecycle = CreateLifecycle(TenantA);

        await store.AddAsync(lifecycle, ct: TestContext.Current.CancellationToken);

        var persisted = await store.GetAsync(
            new UserLifecycleKey(TenantA, lifecycle.UserKey), ct: TestContext.Current.CancellationToken);

        persisted.Should().NotBeNull();
        persisted!.Id.Should().Be(lifecycle.Id);
        persisted.Tenant.Should().Be(TenantA);
        persisted.UserKey.Should().Be(lifecycle.UserKey);
        persisted.Status.Should().Be(UserStatus.Active);
        persisted.SecurityVersion.Should().Be(0);
        persisted.CreatedAt.Should().Be(Now);
        persisted.Version.Should().Be(0);
    }

    [Fact]
    public async Task GetAsync_WhenMissing_ReturnsNull()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var result = await store.GetAsync(
            new UserLifecycleKey(TenantA, UserKey.New()), ct: TestContext.Current.CancellationToken);

        result.Should().BeNull();
    }

    [Fact]
    public async Task ExistsAsync_WhenPresent_ReturnsTrue()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var lifecycle = CreateLifecycle(TenantA);
        await store.AddAsync(lifecycle, ct: TestContext.Current.CancellationToken);

        var result = await store.ExistsAsync(
            new UserLifecycleKey(TenantA, lifecycle.UserKey), ct: TestContext.Current.CancellationToken);

        result.Should().BeTrue();
    }

    [Fact]
    public async Task ExistsAsync_WhenMissing_ReturnsFalse()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var result = await store.ExistsAsync(
            new UserLifecycleKey(TenantA, UserKey.New()), ct: TestContext.Current.CancellationToken);

        result.Should().BeFalse();
    }

    [Fact]
    public async Task AddAsync_WhenSameUserAlreadyExists_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var user = UserKey.New();

        await store.AddAsync(CreateLifecycle(TenantA, user), ct: TestContext.Current.CancellationToken);

        var act = () => store.AddAsync(
            CreateLifecycle(TenantA, user));

        await act.Should()
            .ThrowAsync<UAuthConflictException>();
    }

    [Fact]
    public async Task AddAsync_WhenVersionIsNotZero_IsRejected()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var lifecycle = CreateLifecycle(TenantA);
        lifecycle.Version = 42;

        var act = () => store.AddAsync(lifecycle);

        await act.Should()
            .ThrowAsync<InvalidOperationException>();
    }

    // ============================================================
    // SAVE
    // ============================================================

    [Fact]
    public async Task SaveAsync_PersistsDomainChanges_AndIncrementsVersion()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var lifecycle = CreateLifecycle(TenantA);
        await store.AddAsync(lifecycle, ct: TestContext.Current.CancellationToken);

        var changedAt = Now.AddMinutes(10);

        lifecycle.ChangeStatus(
            changedAt,
            UserStatus.Suspended);

        lifecycle.IncrementSecurityVersion();

        await store.SaveAsync(
            lifecycle,
            expectedVersion: 0, ct: TestContext.Current.CancellationToken);

        var persisted = await store.GetAsync(
            new UserLifecycleKey(TenantA, lifecycle.UserKey), ct: TestContext.Current.CancellationToken);

        persisted.Should().NotBeNull();
        persisted!.Status.Should().Be(UserStatus.Suspended);
        persisted.SecurityVersion.Should().Be(1);
        persisted.UpdatedAt.Should().Be(changedAt);
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task SaveAsync_WhenMissing_ThrowsNotFound()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var lifecycle = CreateLifecycle(TenantA);

        var act = () => store.SaveAsync(
            lifecycle,
            expectedVersion: 0);

        await act.Should()
            .ThrowAsync<UAuthNotFoundException>();
    }

    [Fact]
    public async Task SaveAsync_WhenVersionIsStale_ThrowsConcurrency()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var lifecycle = CreateLifecycle(TenantA);
        await store.AddAsync(lifecycle, ct: TestContext.Current.CancellationToken);

        lifecycle.IncrementSecurityVersion();

        await store.SaveAsync(lifecycle, 0, ct: TestContext.Current.CancellationToken);

        lifecycle.IncrementSecurityVersion();

        var act = () => store.SaveAsync(
            lifecycle,
            expectedVersion: 0);

        await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();
    }

    // ============================================================
    // DELETE
    // ============================================================

    [Fact]
    public async Task DeleteAsync_Soft_PreservesRecordAndDeletionState()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var lifecycle = CreateLifecycle(TenantA);
        var key = new UserLifecycleKey(TenantA, lifecycle.UserKey);

        await store.AddAsync(lifecycle, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            key,
            expectedVersion: 0,
            Now.AddHours(1), ct: TestContext.Current.CancellationToken);

        var persisted = await store.GetAsync(key, ct: TestContext.Current.CancellationToken);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeTrue();
        persisted.DeletedAt.Should().Be(Now.AddHours(1));
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task DeleteAsync_WhenMissing_ThrowsNotFound()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var act = () => store.DeleteAsync(
            new UserLifecycleKey(TenantA, UserKey.New()),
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

        var lifecycle = CreateLifecycle(TenantA);
        var key = new UserLifecycleKey(TenantA, lifecycle.UserKey);

        await store.AddAsync(lifecycle, ct: TestContext.Current.CancellationToken);

        lifecycle.IncrementSecurityVersion();
        await store.SaveAsync(lifecycle, 0, ct: TestContext.Current.CancellationToken);

        var act = () => store.DeleteAsync(
            key,
            expectedVersion: 0,
            Now);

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
        var lifecycle = CreateLifecycle(TenantB);

        var act = () => store.AddAsync(lifecycle);

        await act.Should()
            .ThrowAsync<UAuthConflictException>();
    }

    [Fact]
    public async Task SaveAsync_WhenEntityBelongsToDifferentTenant_IsRejected()
    {
        await using var db = await CreateDatabaseAsync();

        var storeA = db.CreateStore(TenantA);
        var storeB = db.CreateStore(TenantB);

        var lifecycle = CreateLifecycle(TenantB);
        await storeB.AddAsync(lifecycle, ct: TestContext.Current.CancellationToken);

        var act = () => storeA.SaveAsync(
            lifecycle,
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

        await storeA.AddAsync(CreateLifecycle(TenantA), ct: TestContext.Current.CancellationToken);
        await storeB.AddAsync(CreateLifecycle(TenantB), ct: TestContext.Current.CancellationToken);

        var resultA = await storeA.QueryAsync(
            new UserLifecycleQuery(), ct: TestContext.Current.CancellationToken);

        var resultB = await storeB.QueryAsync(
            new UserLifecycleQuery(), ct: TestContext.Current.CancellationToken);

        resultA.Items.Should().ContainSingle();
        resultA.Items.Single().Tenant.Should().Be(TenantA);

        resultB.Items.Should().ContainSingle();
        resultB.Items.Single().Tenant.Should().Be(TenantB);
    }

    // ============================================================
    // QUERY - DELETION
    // ============================================================

    [Fact]
    public async Task QueryAsync_ByDefault_ExcludesDeleted()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var active = CreateLifecycle(TenantA);
        var deleted = CreateLifecycle(TenantA);

        await store.AddAsync(active, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(deleted, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new UserLifecycleKey(TenantA, deleted.UserKey),
            0,
            Now.AddHours(1), ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new UserLifecycleQuery(), ct: TestContext.Current.CancellationToken);

        result.Items.Should().ContainSingle();
        result.Items.Single().UserKey.Should().Be(active.UserKey);
        result.TotalCount.Should().Be(1);
    }

    [Fact]
    public async Task QueryAsync_IncludeDeleted_ReturnsDeletedRecords()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var active = CreateLifecycle(TenantA);
        var deleted = CreateLifecycle(TenantA);

        await store.AddAsync(active, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(deleted, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new UserLifecycleKey(TenantA, deleted.UserKey),
            0,
            Now.AddHours(1), ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new UserLifecycleQuery
            {
                DeletionFilter = SoftDeleteFilter.IncludeDeleted
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Should().HaveCount(2);
        result.TotalCount.Should().Be(2);

        result.Items.Should()
            .Contain(x => x.UserKey == deleted.UserKey && x.IsDeleted);
    }

    // ============================================================
    // QUERY - STATUS
    // ============================================================

    [Fact]
    public async Task QueryAsync_Status_FiltersResults()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var active = CreateLifecycle(TenantA);

        var suspended = CreateLifecycle(TenantA);
        suspended.ChangeStatus(
            Now.AddMinutes(1),
            UserStatus.Suspended);

        await store.AddAsync(active, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(suspended, ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new UserLifecycleQuery
            {
                Status = UserStatus.Suspended
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Should().ContainSingle();
        result.Items.Single().UserKey.Should().Be(suspended.UserKey);
        result.TotalCount.Should().Be(1);
    }

    // ============================================================
    // QUERY - PAGINATION
    // ============================================================

    [Fact]
    public async Task QueryAsync_AppliesPagination()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        for (var i = 0; i < 5; i++)
        {
            await store.AddAsync(
                CreateLifecycle(
                    TenantA,
                    createdAt: Now.AddMinutes(i)), ct: TestContext.Current.CancellationToken);
        }

        var result = await store.QueryAsync(
            new UserLifecycleQuery
            {
                PageNumber = 2,
                PageSize = 2,
                SortBy = nameof(UserLifecycle.CreatedAt)
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Should().HaveCount(2);
        result.TotalCount.Should().Be(5);
        result.PageNumber.Should().Be(2);
        result.PageSize.Should().Be(2);

        result.Items[0].CreatedAt.Should().Be(Now.AddMinutes(2));
        result.Items[1].CreatedAt.Should().Be(Now.AddMinutes(3));
    }

    // ============================================================
    // QUERY - SORT
    // ============================================================

    [Fact]
    public async Task QueryAsync_SortsCreatedAtAscending()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var third = CreateLifecycle(
            TenantA,
            createdAt: Now.AddMinutes(3));

        var first = CreateLifecycle(
            TenantA,
            createdAt: Now.AddMinutes(1));

        var second = CreateLifecycle(
            TenantA,
            createdAt: Now.AddMinutes(2));

        await store.AddAsync(third, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(first, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(second, ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new UserLifecycleQuery
            {
                SortBy = nameof(UserLifecycle.CreatedAt),
                Descending = false
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Select(x => x.CreatedAt)
            .Should()
            .ContainInOrder(
                Now.AddMinutes(1),
                Now.AddMinutes(2),
                Now.AddMinutes(3));
    }

    [Fact]
    public async Task QueryAsync_SortsCreatedAtDescending()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        await store.AddAsync(
            CreateLifecycle(TenantA, createdAt: Now.AddMinutes(1)), ct: TestContext.Current.CancellationToken);

        await store.AddAsync(
            CreateLifecycle(TenantA, createdAt: Now.AddMinutes(3)), ct: TestContext.Current.CancellationToken);

        await store.AddAsync(
            CreateLifecycle(TenantA, createdAt: Now.AddMinutes(2)), ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new UserLifecycleQuery
            {
                SortBy = nameof(UserLifecycle.CreatedAt),
                Descending = true
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Select(x => x.CreatedAt)
            .Should()
            .ContainInOrder(
                Now.AddMinutes(3),
                Now.AddMinutes(2),
                Now.AddMinutes(1));
    }

    [Fact]
    public async Task QueryAsync_SortByUserKey_IsSupported()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var firstUser = UserKey.FromString("user-a");
        var secondUser = UserKey.FromString("user-b");
        var thirdUser = UserKey.FromString("user-c");

        await store.AddAsync(CreateLifecycle(TenantA, thirdUser), ct: TestContext.Current.CancellationToken);
        await store.AddAsync(CreateLifecycle(TenantA, firstUser), ct: TestContext.Current.CancellationToken);
        await store.AddAsync(CreateLifecycle(TenantA, secondUser), ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new UserLifecycleQuery
            {
                SortBy = nameof(UserLifecycle.UserKey),
                Descending = false
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Select(x => x.UserKey.Value)
            .Should()
            .ContainInOrder(
                firstUser.Value,
                secondUser.Value,
                thirdUser.Value);
    }

    [Fact]
    public async Task QueryAsync_SortByDeletedAt_IsSupported()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);

        var first = CreateLifecycle(TenantA);
        var second = CreateLifecycle(TenantA);

        await store.AddAsync(first, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(second, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new UserLifecycleKey(TenantA, first.UserKey),
            0,
            Now.AddHours(1), ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new UserLifecycleKey(TenantA, second.UserKey),
            0,
            Now.AddHours(2), ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new UserLifecycleQuery
            {
                DeletionFilter = SoftDeleteFilter.IncludeDeleted,
                SortBy = nameof(UserLifecycle.DeletedAt),
                Descending = false
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Select(x => x.DeletedAt)
            .Should()
            .ContainInOrder(
                Now.AddHours(1),
                Now.AddHours(2));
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
            new UserLifecycleKey(TenantA, UserKey.New()),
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
            CreateLifecycle(TenantA),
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
            new UserLifecycleQuery(),
            cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();
    }

    [Theory]
    [InlineData(UserStatus.Active)]
    [InlineData(UserStatus.Suspended)]
    public async Task RestoreAsync_PreservesOriginalStatusAndSecurityVersion(UserStatus status)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var lifecycle = CreateLifecycle(TenantA);
        var key = new UserLifecycleKey(TenantA, lifecycle.UserKey);

        lifecycle.ChangeStatus(Now, status);

        await store.AddAsync(lifecycle, ct);

        var deletedAt = Now.AddHours(1);
        var restoredAt = Now.AddHours(2);

        await store.DeleteAsync(key, 0, deletedAt, ct);

        var deleted = await store.GetAsync(key, ct);

        deleted.Should().NotBeNull();
        deleted!.IsDeleted.Should().BeTrue();
        deleted.IsActive.Should().BeFalse();
        deleted.Status.Should().Be(status);
        deleted.SecurityVersion.Should().Be(1);
        deleted.Version.Should().Be(1);

        await store.RestoreAsync(key, 1, restoredAt, ct);

        var restored = await store.GetAsync(key, ct);

        restored.Should().NotBeNull();
        restored!.Id.Should().Be(lifecycle.Id);
        restored.UserKey.Should().Be(lifecycle.UserKey);
        restored.Tenant.Should().Be(TenantA);
        restored.IsDeleted.Should().BeFalse();
        restored.DeletedAt.Should().BeNull();
        restored.Status.Should().Be(status);
        restored.IsActive.Should().Be(status == UserStatus.Active);
        restored.CreatedAt.Should().Be(Now);
        restored.UpdatedAt.Should().Be(restoredAt);
        restored.SecurityVersion.Should().Be(1);
        restored.Version.Should().Be(2);
    }

    [Fact]
    public async Task RestoreAsync_WhenVersionIsStale_ThrowsConcurrency()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var lifecycle = CreateLifecycle(TenantA);
        var key = new UserLifecycleKey(TenantA, lifecycle.UserKey);
        var deletedAt = Now.AddHours(1);

        await store.AddAsync(lifecycle, ct);
        await store.DeleteAsync(key, 0, deletedAt, ct);

        var act = () => store.RestoreAsync(
            key,
            expectedVersion: 0,
            Now.AddHours(2),
            ct);

        await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeTrue();
        persisted.DeletedAt.Should().Be(deletedAt);
        persisted.SecurityVersion.Should().Be(1);
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task RestoreAsync_WhenNotDeleted_DoesNotModifyEntity()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var lifecycle = CreateLifecycle(TenantA);
        var key = new UserLifecycleKey(TenantA, lifecycle.UserKey);

        await store.AddAsync(lifecycle, ct);

        await store.RestoreAsync(
            key,
            expectedVersion: 0,
            Now.AddHours(1),
            ct);

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeFalse();
        persisted.IsActive.Should().BeTrue();
        persisted.DeletedAt.Should().BeNull();
        persisted.UpdatedAt.Should().BeNull();
        persisted.SecurityVersion.Should().Be(0);
        persisted.Version.Should().Be(0);
    }

    [Fact]
    public async Task Lifecycle_DeleteRestoreDeletePurge_CompletesFullLifecycle()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var lifecycle = CreateLifecycle(TenantA);
        var key = new UserLifecycleKey(TenantA, lifecycle.UserKey);

        await store.AddAsync(lifecycle, ct);

        // First deletion.
        await store.DeleteAsync(key, 0, Now.AddHours(1), ct);

        var deleted = await store.GetAsync(key, ct);

        deleted.Should().NotBeNull();
        deleted!.IsDeleted.Should().BeTrue();
        deleted.SecurityVersion.Should().Be(1);
        deleted.Version.Should().Be(1);

        // Restore without resetting security version.
        await store.RestoreAsync(key, 1, Now.AddHours(2), ct);

        var restored = await store.GetAsync(key, ct);

        restored.Should().NotBeNull();
        restored!.IsDeleted.Should().BeFalse();
        restored.IsActive.Should().BeTrue();
        restored.SecurityVersion.Should().Be(1);
        restored.Version.Should().Be(2);

        // Delete again.
        var deletedAgainAt = Now.AddHours(3);

        await store.DeleteAsync(key, 2, deletedAgainAt, ct);

        var deletedAgain = await store.GetAsync(key, ct);

        deletedAgain.Should().NotBeNull();
        deletedAgain!.IsDeleted.Should().BeTrue();
        deletedAgain.DeletedAt.Should().Be(deletedAgainAt);
        deletedAgain.SecurityVersion.Should().Be(2);
        deletedAgain.Version.Should().Be(3);

        // Purge at the exact permitted cutoff.
        await store.PurgeAsync(
            key,
            expectedVersion: 3,
            deletedBeforeOrAt: deletedAgainAt,
            ct: ct);

        (await store.GetAsync(key, ct))
            .Should().BeNull();

        (await store.ExistsAsync(key, ct))
            .Should().BeFalse();

        var result = await store.QueryAsync(
            new UserLifecycleQuery
            {
                DeletionFilter = SoftDeleteFilter.IncludeDeleted
            },
            ct);

        result.Items.Should().BeEmpty();
        result.TotalCount.Should().Be(0);
    }

    [Fact]
    public async Task PurgeAsync_WhenNotDeleted_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var lifecycle = CreateLifecycle(TenantA);
        var key = new UserLifecycleKey(TenantA, lifecycle.UserKey);

        await store.AddAsync(lifecycle, ct);

        var act = () => store.PurgeAsync(
            key,
            expectedVersion: 0,
            deletedBeforeOrAt: Now.AddDays(30),
            ct: ct);

        var exception = await act.Should().ThrowAsync<UAuthConflictException>();
        exception.Which.Code.Should().Be("entity_not_deleted");

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeFalse();
        persisted.IsActive.Should().BeTrue();
        persisted.SecurityVersion.Should().Be(0);
        persisted.Version.Should().Be(0);
    }

    [Fact]
    public async Task PurgeAsync_WhenDeletionIsNewerThanCutoff_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var lifecycle = CreateLifecycle(TenantA);
        var key = new UserLifecycleKey(TenantA, lifecycle.UserKey);

        await store.AddAsync(lifecycle, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(key, 0, deletedAt, ct);

        var act = () => store.PurgeAsync(
            key,
            expectedVersion: 1,
            deletedBeforeOrAt: deletedAt.AddTicks(-1),
            ct: ct);

        var exception = await act.Should().ThrowAsync<UAuthConflictException>();
        exception.Which.Code.Should().Be("purge_minimum_deletion_age_not_met");

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeTrue();
        persisted.DeletedAt.Should().Be(deletedAt);
        persisted.SecurityVersion.Should().Be(1);
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task PurgeAsync_WhenVersionIsStale_ThrowsConcurrency()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var lifecycle = CreateLifecycle(TenantA);
        var key = new UserLifecycleKey(TenantA, lifecycle.UserKey);

        await store.AddAsync(lifecycle, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(key, 0, deletedAt, ct);

        var act = () => store.PurgeAsync(
            key,
            expectedVersion: 0,
            deletedBeforeOrAt: deletedAt,
            ct: ct);

        await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeTrue();
        persisted.DeletedAt.Should().Be(deletedAt);
        persisted.Version.Should().Be(1);
        persisted.SecurityVersion.Should().Be(1);
    }

    [Fact]
    public async Task DeleteAndRestore_WhenRepeated_DoNotModifyVersionsOrTimestamps()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var lifecycle = CreateLifecycle(TenantA);
        var key = new UserLifecycleKey(TenantA, lifecycle.UserKey);

        await store.AddAsync(lifecycle, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(key, 0, deletedAt, ct);

        // Repeated deletion must be a no-op.
        await store.DeleteAsync(key, 1, Now.AddHours(2), ct);

        var deleted = await store.GetAsync(key, ct);

        deleted.Should().NotBeNull();
        deleted!.IsDeleted.Should().BeTrue();
        deleted.DeletedAt.Should().Be(deletedAt);
        deleted.UpdatedAt.Should().Be(deletedAt);
        deleted.SecurityVersion.Should().Be(1);
        deleted.Version.Should().Be(1);

        var restoredAt = Now.AddHours(3);

        await store.RestoreAsync(key, 1, restoredAt, ct);

        // Repeated restoration must be a no-op.
        await store.RestoreAsync(key, 2, Now.AddHours(4), ct);

        var restored = await store.GetAsync(key, ct);

        restored.Should().NotBeNull();
        restored!.IsDeleted.Should().BeFalse();
        restored.DeletedAt.Should().BeNull();
        restored.UpdatedAt.Should().Be(restoredAt);
        restored.SecurityVersion.Should().Be(1);
        restored.Version.Should().Be(2);
    }

    [Fact]
    public async Task SaveAsync_WhenDeletionStateIsChanged_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var lifecycle = CreateLifecycle(TenantA);
        var key = new UserLifecycleKey(TenantA, lifecycle.UserKey);

        await store.AddAsync(lifecycle, ct);

        lifecycle.MarkDeleted(Now.AddHours(1));

        var act = () => store.SaveAsync(
            lifecycle,
            expectedVersion: 0,
            ct: ct);

        var exception = await act.Should().ThrowAsync<UAuthConflictException>();
        exception.Which.Code.Should().Be("invalid_lifecycle_transition");

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeFalse();
        persisted.DeletedAt.Should().BeNull();
        persisted.SecurityVersion.Should().Be(0);
        persisted.Version.Should().Be(0);
    }

    [Fact]
    public async Task SaveAsync_WhenEntityIsDeleted_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var lifecycle = CreateLifecycle(TenantA);
        var key = new UserLifecycleKey(TenantA, lifecycle.UserKey);

        await store.AddAsync(lifecycle, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(key, 0, deletedAt, ct);

        var deleted = await store.GetAsync(key, ct);

        deleted.Should().NotBeNull();

        deleted!.IncrementSecurityVersion();

        var act = () => store.SaveAsync(
            deleted,
            expectedVersion: 1,
            ct: ct);

        var exception = await act.Should().ThrowAsync<UAuthConflictException>();
        exception.Which.Code.Should().Be("cannot_update_deleted_entity");

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().BeTrue();
        persisted.DeletedAt.Should().Be(deletedAt);
        persisted.SecurityVersion.Should().Be(1);
        persisted.Version.Should().Be(1);
    }

    [Fact]
    public async Task AddAsync_WhenEntityIsDeleted_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var lifecycle = CreateLifecycle(TenantA);
        var key = new UserLifecycleKey(TenantA, lifecycle.UserKey);

        lifecycle.MarkDeleted(Now.AddHours(1));

        var act = () => store.AddAsync(lifecycle, ct);

        var exception = await act.Should().ThrowAsync<UAuthConflictException>();
        exception.Which.Code.Should().Be("cannot_add_deleted_entity");

        (await store.GetAsync(key, ct))
            .Should().BeNull();
    }

    [Fact]
    public async Task QueryAsync_OnlyDeleted_ReturnsOnlyDeletedRecords()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var active = CreateLifecycle(TenantA);
        var deleted = CreateLifecycle(TenantA);
        var restored = CreateLifecycle(TenantA);

        await store.AddAsync(active, ct);
        await store.AddAsync(deleted, ct);
        await store.AddAsync(restored, ct);

        await store.DeleteAsync(
            new UserLifecycleKey(TenantA, deleted.UserKey),
            0,
            Now.AddHours(1),
            ct);

        var restoredKey = new UserLifecycleKey(
            TenantA,
            restored.UserKey);

        await store.DeleteAsync(
            restoredKey,
            0,
            Now.AddHours(1),
            ct);

        await store.RestoreAsync(
            restoredKey,
            1,
            Now.AddHours(2),
            ct);

        var result = await store.QueryAsync(
            new UserLifecycleQuery
            {
                DeletionFilter = SoftDeleteFilter.OnlyDeleted
            },
            ct);

        result.TotalCount.Should().Be(1);
        result.Items.Should().ContainSingle();

        var item = result.Items.Single();

        item.UserKey.Should().Be(deleted.UserKey);
        item.IsDeleted.Should().BeTrue();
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

        var lifecycle = CreateLifecycle(TenantB);
        var key = new UserLifecycleKey(TenantB, lifecycle.UserKey);

        await storeB.AddAsync(lifecycle, ct);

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
        persisted!.IsDeleted.Should().BeTrue();
        persisted.DeletedAt.Should().Be(deletedAt);
        persisted.Version.Should().Be(1);
        persisted.SecurityVersion.Should().Be(1);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenCancelled_DoesNotModifyEntity(bool purge)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(TenantA);
        var ct = TestContext.Current.CancellationToken;

        var lifecycle = CreateLifecycle(TenantA);
        var key = new UserLifecycleKey(TenantA, lifecycle.UserKey);

        await store.AddAsync(lifecycle, ct);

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
        persisted.SecurityVersion.Should().Be(1);
    }
}
