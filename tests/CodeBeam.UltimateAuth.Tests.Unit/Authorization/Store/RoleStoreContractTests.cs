using CodeBeam.UltimateAuth.Authorization;
using CodeBeam.UltimateAuth.Authorization.Contracts;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using AwesomeAssertions;

namespace CodeBeam.UltimateAuth.Tests.Contracts.Authorization;

public abstract class RoleStoreContractTests
{
    protected abstract Task<IRoleStoreTestDatabase> CreateDatabaseAsync();

    protected virtual TenantKey Tenant => TenantKey.Single;

    // ---------------------------------------------------------
    // Add / Get
    // ---------------------------------------------------------

    [Fact]
    public async Task AddAsync_WhenValid_PersistsRole()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);

        var role = CreateRole("Administrators");

        await store.AddAsync(role, ct: TestContext.Current.CancellationToken);

        var result = await store.GetAsync(
            new RoleKey(Tenant, role.Id), ct: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.Id.Should().Be(role.Id);
        result.Tenant.Should().Be(Tenant);
        result.Name.Should().Be(role.Name);
        result.NormalizedName.Should().Be(role.NormalizedName);
        result.Permissions.Should().BeEquivalentTo(role.Permissions);
    }

    [Fact]
    public async Task AddAsync_WhenActiveNormalizedNameAlreadyExists_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);

        var first = CreateRole("Administrators");
        var duplicate = CreateRole("  administrators  ");

        await store.AddAsync(first, ct: TestContext.Current.CancellationToken);

        var act = () => store.AddAsync(duplicate);

        await act.Should()
            .ThrowAsync<UAuthConflictException>();
    }

    [Fact]
    public async Task AddAsync_WhenDeletedRoleHasSameNormalizedName_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);

        var first = CreateRole("Administrators");

        await store.AddAsync(first, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new RoleKey(Tenant, first.Id),
            first.Version,
            Now, ct: TestContext.Current.CancellationToken);

        var replacement = CreateRole("Administrators");

        var act = () => store.AddAsync(replacement);

        await act.Should()
            .ThrowAsync<UAuthConflictException>();
    }

    // ---------------------------------------------------------
    // Name lookup
    // ---------------------------------------------------------

    [Fact]
    public async Task GetByNameAsync_WhenRoleExists_ReturnsRole()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);

        var role = CreateRole("Administrators");

        await store.AddAsync(role, ct: TestContext.Current.CancellationToken);

        var result = await store.GetByNameAsync(
            role.NormalizedName, ct: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.Id.Should().Be(role.Id);
        result.Name.Should().Be(role.Name);
    }

    [Fact]
    public async Task GetByNameAsync_WhenRoleIsDeleted_ReturnsNull()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);

        var role = CreateRole("Administrators");

        await store.AddAsync(role, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new RoleKey(Tenant, role.Id),
            role.Version,
            Now, ct: TestContext.Current.CancellationToken);

        var result = await store.GetByNameAsync(
            role.NormalizedName, ct: TestContext.Current.CancellationToken);

        result.Should().BeNull();
    }

    // ---------------------------------------------------------
    // GetByIds
    // ---------------------------------------------------------

    [Fact]
    public async Task GetByIdsAsync_ReturnsOnlyRequestedRoles()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);

        var admin = CreateRole("Administrators");
        var operatorRole = CreateRole("Operators");
        var unrelated = CreateRole("Auditors");

        await store.AddAsync(admin, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(operatorRole, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(unrelated, ct: TestContext.Current.CancellationToken);

        var result = await store.GetByIdsAsync(
            [admin.Id, operatorRole.Id], ct: TestContext.Current.CancellationToken);

        result.Select(x => x.Id)
            .Should()
            .BeEquivalentTo([admin.Id, operatorRole.Id]);

        result.Should()
            .NotContain(x => x.Id == unrelated.Id);
    }

    [Fact]
    public async Task GetByIdsAsync_DoesNotReturnDeletedRoles()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);

        var active = CreateRole("Active");
        var deleted = CreateRole("Deleted");

        await store.AddAsync(active, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(deleted, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new RoleKey(Tenant, deleted.Id),
            deleted.Version,
            Now, ct: TestContext.Current.CancellationToken);

        var result = await store.GetByIdsAsync(
            [active.Id, deleted.Id], ct: TestContext.Current.CancellationToken);

        result.Should().ContainSingle();
        result.Single().Id.Should().Be(active.Id);
    }

    // ---------------------------------------------------------
    // Save / concurrency
    // ---------------------------------------------------------

    [Fact]
    public async Task SaveAsync_WhenRoleIsChanged_PersistsChanges()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);

        var role = CreateRole("Administrators");

        await store.AddAsync(role, ct: TestContext.Current.CancellationToken);

        var persisted = await store.GetAsync(
            new RoleKey(Tenant, role.Id), ct: TestContext.Current.CancellationToken);

        persisted.Should().NotBeNull();

        var expectedVersion = persisted!.Version;

        persisted.Rename("Operators", Now.AddMinutes(1));

        await store.SaveAsync(
            persisted,
            expectedVersion, ct: TestContext.Current.CancellationToken);

        var result = await store.GetAsync(
            new RoleKey(Tenant, role.Id), ct: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.Name.Should().Be("Operators");
        result.Version.Should().BeGreaterThan(expectedVersion);
    }

    [Fact]
    public async Task SaveAsync_WhenExpectedVersionIsStale_ThrowsConcurrency()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);

        var role = CreateRole("Administrators");

        await store.AddAsync(role, ct: TestContext.Current.CancellationToken);

        var persisted = await store.GetAsync(
            new RoleKey(Tenant, role.Id), ct: TestContext.Current.CancellationToken);

        persisted.Should().NotBeNull();

        persisted!.Rename(
            "Operators",
            Now.AddMinutes(1));

        var staleVersion = persisted.Version + 100;

        var act = () => store.SaveAsync(
            persisted,
            staleVersion);

        await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();
    }

    [Fact]
    public async Task SaveAsync_WhenRenamedToExistingActiveRole_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);

        var admin = CreateRole("Administrators");
        var operators = CreateRole("Operators");

        await store.AddAsync(admin, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(operators, ct: TestContext.Current.CancellationToken);

        var persisted = await store.GetAsync(
            new RoleKey(Tenant, operators.Id), ct: TestContext.Current.CancellationToken);

        persisted.Should().NotBeNull();

        var expectedVersion = persisted!.Version;

        persisted.Rename(
            "Administrators",
            Now.AddMinutes(1));

        var act = () => store.SaveAsync(
            persisted,
            expectedVersion);

        await act.Should()
            .ThrowAsync<UAuthConflictException>();
    }

    // ---------------------------------------------------------
    // Delete
    // ---------------------------------------------------------

    [Fact]
    public async Task DeleteAsync_WhenSoftDeleted_KeepsRoleButMarksDeleted()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);

        var role = CreateRole("Administrators");

        await store.AddAsync(role, ct: TestContext.Current.CancellationToken);

        var deletedAt = Now.AddMinutes(1);

        await store.DeleteAsync(
            new RoleKey(Tenant, role.Id),
            role.Version,
            deletedAt, ct: TestContext.Current.CancellationToken);

        var result = await store.GetAsync(
            new RoleKey(Tenant, role.Id), ct: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.IsDeleted.Should().BeTrue();
        result.DeletedAt.Should().Be(deletedAt);
    }

    [Fact]
    public async Task DeleteAsync_WhenExpectedVersionIsStale_ThrowsConcurrency()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);

        var role = CreateRole("Administrators");

        await store.AddAsync(role, ct: TestContext.Current.CancellationToken);

        var act = () => store.DeleteAsync(
            new RoleKey(Tenant, role.Id),
            role.Version + 100,
            Now);

        await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();
    }

    // ---------------------------------------------------------
    // Query
    // ---------------------------------------------------------

    [Fact]
    public async Task QueryAsync_WhenIncludeDeletedIsFalse_ExcludesDeletedRoles()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);

        var active = CreateRole("Active");
        var deleted = CreateRole("Deleted");

        await store.AddAsync(active, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(deleted, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new RoleKey(Tenant, deleted.Id),
            deleted.Version,
            Now, ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new RoleQuery
            {
                DeletionFilter = SoftDeleteFilter.ExcludeDeleted
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Should()
            .Contain(x => x.Id == active.Id);

        result.Items.Should()
            .NotContain(x => x.Id == deleted.Id);
    }

    [Fact]
    public async Task QueryAsync_WhenIncludeDeletedIsTrue_IncludesDeletedRoles()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);

        var active = CreateRole("Active");
        var deleted = CreateRole("Deleted");

        await store.AddAsync(active, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(deleted, ct: TestContext.Current.CancellationToken);

        await store.DeleteAsync(
            new RoleKey(Tenant, deleted.Id),
            deleted.Version,
            Now, ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new RoleQuery
            {
                DeletionFilter = SoftDeleteFilter.IncludeDeleted
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Select(x => x.Id)
            .Should()
            .Contain([active.Id, deleted.Id]);
    }

    [Fact]
    public async Task QueryAsync_WhenSearchSpecified_SearchesNormalizedName()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);

        var admin = CreateRole("Global Administrators");
        var operators = CreateRole("Operators");

        await store.AddAsync(admin, ct: TestContext.Current.CancellationToken);
        await store.AddAsync(operators, ct: TestContext.Current.CancellationToken);

        var result = await store.QueryAsync(
            new RoleQuery
            {
                Search = " admin "
            }, ct: TestContext.Current.CancellationToken);

        result.Items.Should().ContainSingle();
        result.Items.Single().Id.Should().Be(admin.Id);
    }

    [Fact]
    public async Task QueryAsync_SortsBeforeApplyingPagination()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);

        foreach (var name in new[]
        {
            "Charlie",
            "Alpha",
            "Echo",
            "Bravo",
            "Delta"
        })
        {
            await store.AddAsync(CreateRole(name), ct: TestContext.Current.CancellationToken);
        }

        var result = await store.QueryAsync(
            new RoleQuery
            {
                PageNumber = 2,
                PageSize = 2,
                SortBy = nameof(Role.Name),
                Descending = false
            }, ct: TestContext.Current.CancellationToken);

        result.TotalCount.Should().Be(5);
        result.PageNumber.Should().Be(2);
        result.PageSize.Should().Be(2);

        result.Items
            .Select(x => x.Name)
            .Should()
            .ContainInOrder("Charlie", "Delta");
    }

    // ---------------------------------------------------------
    // Tenant isolation
    // ---------------------------------------------------------

    [Fact]
    public async Task Store_IsTenantIsolated()
    {
        await using var db = await CreateDatabaseAsync();

        var tenantA = TestIds.Tenant("tenant-a");
        var tenantB = TestIds.Tenant("tenant-b");

        var storeA = db.CreateStore(tenantA);
        var storeB = db.CreateStore(tenantB);

        var roleA = CreateRole(
            "Administrators",
            tenantA);

        await storeA.AddAsync(roleA, ct: TestContext.Current.CancellationToken);

        var fromA = await storeA.GetAsync(
            new RoleKey(tenantA, roleA.Id), ct: TestContext.Current.CancellationToken);

        var fromB = await storeB.GetAsync(
            new RoleKey(tenantB, roleA.Id), ct: TestContext.Current.CancellationToken);

        fromA.Should().NotBeNull();
        fromB.Should().BeNull();

        var queryB = await storeB.QueryAsync(
            new RoleQuery
            {
                DeletionFilter = SoftDeleteFilter.IncludeDeleted
            }, ct: TestContext.Current.CancellationToken);

        queryB.Items.Should()
            .NotContain(x => x.Id == roleA.Id);
    }

    [Fact]
    public async Task RestoreAsync_PreservesRoleAndPermissions()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);
        var ct = TestContext.Current.CancellationToken;

        var role = CreateRole("Administrators");

        role.AddPermission(new Permission("reports.read"), Now);
        role.AddPermission(new Permission("reports.export"), Now);

        var key = new RoleKey(Tenant, role.Id);

        await store.AddAsync(role, ct);

        var deletedAt = Now.AddHours(1);
        var restoredAt = Now.AddHours(2);

        await store.DeleteAsync(key, 0, deletedAt, ct);

        var deleted = await store.GetAsync(key, ct);

        deleted.Should().NotBeNull();
        deleted!.IsDeleted.Should().BeTrue();
        deleted.DeletedAt.Should().Be(deletedAt);
        deleted.Permissions.Should().BeEquivalentTo(role.Permissions);
        deleted.Version.Should().Be(1);

        (await store.GetByNameAsync(role.NormalizedName, ct))
            .Should().BeNull();

        (await store.GetByIdsAsync([role.Id], ct))
            .Should().BeEmpty();

        var deletedByName = await store.GetByNameAsync(
            role.NormalizedName,
            includeDeleted: true,
            ct: ct);

        deletedByName.Should().NotBeNull();
        deletedByName!.Id.Should().Be(role.Id);
        deletedByName.IsDeleted.Should().BeTrue();

        await store.RestoreAsync(key, 1, restoredAt, ct);

        var restored = await store.GetAsync(key, ct);

        restored.Should().NotBeNull();
        restored!.Id.Should().Be(role.Id);
        restored.Tenant.Should().Be(role.Tenant);
        restored.Name.Should().Be(role.Name);
        restored.NormalizedName.Should().Be(role.NormalizedName);
        restored.Permissions.Should().BeEquivalentTo(role.Permissions);
        restored.CreatedAt.Should().Be(role.CreatedAt);
        restored.UpdatedAt.Should().Be(restoredAt);
        restored.IsDeleted.Should().BeFalse();
        restored.DeletedAt.Should().BeNull();
        restored.Version.Should().Be(2);

        var resolved = await store.GetByNameAsync(
            role.NormalizedName, ct);

        resolved.Should().NotBeNull();
        resolved!.Id.Should().Be(role.Id);

        var roles = await store.GetByIdsAsync([role.Id], ct);

        roles.Should().ContainSingle();
        roles.Single().Permissions
            .Should().BeEquivalentTo(role.Permissions);
    }

    [Fact]
    public async Task SaveAsync_WhenRenamedToDeletedRoleName_ThrowsConflict()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);
        var ct = TestContext.Current.CancellationToken;

        var original = CreateRole("Administrators");
        var other = CreateRole("Operators");

        var originalKey = new RoleKey(Tenant, original.Id);
        var otherKey = new RoleKey(Tenant, other.Id);

        await store.AddAsync(original, ct);
        await store.AddAsync(other, ct);

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(
            originalKey, 0, deletedAt, ct);

        other.Rename(
            "  administrators  ",
            Now.AddHours(2));

        var act = () => store.SaveAsync(other, 0, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should()
            .Be("role_name_already_exists");

        var persistedOriginal = await store.GetAsync(
            originalKey, ct);

        persistedOriginal.Should().NotBeNull();
        persistedOriginal!.IsDeleted.Should().BeTrue();
        persistedOriginal.Name.Should().Be("Administrators");
        persistedOriginal.Version.Should().Be(1);

        var persistedOther = await store.GetAsync(otherKey, ct);

        persistedOther.Should().NotBeNull();
        persistedOther!.Name.Should().Be("Operators");
        persistedOther.NormalizedName.Should().Be("OPERATORS");
        persistedOther.IsDeleted.Should().BeFalse();
        persistedOther.Version.Should().Be(0);
    }

    [Fact]
    public async Task PurgeAsync_ReleasesRoleNameReservation()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);
        var ct = TestContext.Current.CancellationToken;

        var original = CreateRole("Administrators");

        original.AddPermission(
            new Permission("reports.export"), Now);

        var key = new RoleKey(Tenant, original.Id);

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

        (await store.GetByNameAsync(
            original.NormalizedName,
            includeDeleted: true,
            ct: ct))
            .Should().BeNull();

        var result = await store.QueryAsync(
            new RoleQuery
            {
                DeletionFilter = SoftDeleteFilter.IncludeDeleted
            },
            ct);

        result.Items.Should().BeEmpty();
        result.TotalCount.Should().Be(0);

        var replacement = CreateRole("Administrators");

        await store.AddAsync(replacement, ct);

        var persisted = await store.GetByNameAsync(
            replacement.NormalizedName, ct);

        persisted.Should().NotBeNull();
        persisted!.Id.Should().Be(replacement.Id);
        persisted.Id.Should().NotBe(original.Id);
        persisted.IsDeleted.Should().BeFalse();
        persisted.Permissions.Should().BeEmpty();
        persisted.Version.Should().Be(0);
    }

    [Theory]
    [InlineData(false, "entity_not_deleted")]
    [InlineData(true, "purge_minimum_deletion_age_not_met")]
    public async Task PurgeAsync_WhenLifecycleRequirementsAreNotMet_ThrowsConflict(bool softDelete, string expectedCode)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);
        var ct = TestContext.Current.CancellationToken;

        var role = CreateRole("Administrators");

        role.AddPermission(
            new Permission("reports.read"), Now);

        var key = new RoleKey(Tenant, role.Id);

        await store.AddAsync(role, ct);

        var deletedAt = Now.AddHours(1);

        if (softDelete)
        {
            await store.DeleteAsync(key, 0, deletedAt, ct);
        }

        var expectedVersion = softDelete ? 1 : 0;

        var act = () => store.PurgeAsync(
            key,
            expectedVersion,
            deletedAt.AddTicks(-1),
            ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should().Be(expectedCode);

        var persisted = await store.GetAsync(key, ct);

        persisted.Should().NotBeNull();
        persisted!.IsDeleted.Should().Be(softDelete);
        persisted.Version.Should().Be(expectedVersion);
        persisted.Permissions.Should().BeEquivalentTo(role.Permissions);

        persisted.DeletedAt.Should().Be(softDelete ? deletedAt : (DateTimeOffset?)null);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenVersionIsStale_ThrowsConcurrency(bool purge)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);
        var ct = TestContext.Current.CancellationToken;

        var role = CreateRole("Administrators");

        role.AddPermission(
            new Permission("reports.read"), Now);

        var key = new RoleKey(Tenant, role.Id);

        await store.AddAsync(role, ct);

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
        persisted.Permissions.Should().BeEquivalentTo(role.Permissions);
    }

    [Fact]
    public async Task DeleteAndRestore_WhenRepeated_PreserveVersionsAndTimestamps()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);
        var ct = TestContext.Current.CancellationToken;

        var role = CreateRole("Administrators");

        var key = new RoleKey(Tenant, role.Id);

        await store.AddAsync(role, ct);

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
        var store = db.CreateStore(Tenant);
        var ct = TestContext.Current.CancellationToken;

        var role = CreateRole("Administrators");

        var key = new RoleKey(Tenant, role.Id);

        role.MarkDeleted(Now.AddHours(1));

        var act = () => store.AddAsync(role, ct);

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
    public async Task SaveAsync_WhenLifecycleInvariantIsViolated_ThrowsConflict(bool softDelete, string expectedCode)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);
        var ct = TestContext.Current.CancellationToken;

        var role = CreateRole("Administrators");

        var key = new RoleKey(Tenant, role.Id);

        await store.AddAsync(role, ct);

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
    public async Task SaveAsync_WhenRoleIsDeleted_RejectsPermissionChanges()
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);
        var ct = TestContext.Current.CancellationToken;

        var role = CreateRole("Administrators");

        var originalPermission = new Permission("reports.read");
        var additionalPermission = new Permission("reports.export");

        role.AddPermission(originalPermission, Now);

        var key = new RoleKey(Tenant, role.Id);

        await store.AddAsync(role, ct);

        var snapshot = await store.GetAsync(key, ct);

        snapshot.Should().NotBeNull();

        var deletedAt = Now.AddHours(1);

        await store.DeleteAsync(key, 0, deletedAt, ct);

        snapshot!.AddPermission(
            additionalPermission,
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
        persisted.Permissions.Should().ContainSingle();
        persisted.Permissions.Should().Contain(originalPermission);
        persisted.Permissions.Should().NotContain(additionalPermission);
        persisted.DeletedAt.Should().Be(deletedAt);
        persisted.UpdatedAt.Should().Be(deletedAt);
        persisted.Version.Should().Be(1);
    }

    [Theory]
    [InlineData(SoftDeleteFilter.ExcludeDeleted)]
    [InlineData(SoftDeleteFilter.IncludeDeleted)]
    [InlineData(SoftDeleteFilter.OnlyDeleted)]
    public async Task QueryAsync_CombinesSearchAndDeletionFilter(SoftDeleteFilter filter)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);
        var ct = TestContext.Current.CancellationToken;

        var active = CreateRole("Active Administrators");
        var deleted = CreateRole("Deleted Administrators");
        var restored = CreateRole("Restored Administrators");
        var unrelated = CreateRole("Operators");

        await store.AddAsync(active, ct);
        await store.AddAsync(deleted, ct);
        await store.AddAsync(restored, ct);
        await store.AddAsync(unrelated, ct);

        await store.DeleteAsync(
            new RoleKey(Tenant, deleted.Id),
            0, Now.AddHours(1), ct);

        var restoredKey = new RoleKey(Tenant, restored.Id);

        await store.DeleteAsync(
            restoredKey, 0, Now.AddHours(1), ct);

        await store.RestoreAsync(
            restoredKey, 1, Now.AddHours(2), ct);

        await store.DeleteAsync(
            new RoleKey(Tenant, unrelated.Id),
            0, Now.AddHours(1), ct);

        var result = await store.QueryAsync(
            new RoleQuery
            {
                Search = " administrators ",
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
        result.Items.Select(x => x.Id).Should().BeEquivalentTo(expected);
    }

    [Theory]
    [InlineData("delete")]
    [InlineData("restore")]
    [InlineData("purge")]
    public async Task LifecycleOperation_WhenTenantDoesNotMatch_ThrowsConflict(string operation)
    {
        await using var db = await CreateDatabaseAsync();

        var tenantA = TestIds.Tenant("tenant-a");
        var tenantB = TestIds.Tenant("tenant-b");

        var storeA = db.CreateStore(tenantA);
        var storeB = db.CreateStore(tenantB);

        var ct = TestContext.Current.CancellationToken;

        var role = CreateRole("Administrators", tenantB);

        role.AddPermission(
            new Permission("reports.read"), Now);

        var key = new RoleKey(tenantB, role.Id);

        await storeB.AddAsync(role, ct);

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
        persisted.Permissions.Should().BeEquivalentTo(role.Permissions);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenCancelled_DoesNotModifyRole(bool purge)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);
        var ct = TestContext.Current.CancellationToken;

        var role = CreateRole("Administrators");

        role.AddPermission(
            new Permission("reports.read"), Now);

        var key = new RoleKey(Tenant, role.Id);

        await store.AddAsync(role, ct);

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
        persisted.Permissions.Should().BeEquivalentTo(role.Permissions);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenRoleDoesNotExist_ThrowsNotFound(bool purge)
    {
        await using var db = await CreateDatabaseAsync();
        var store = db.CreateStore(Tenant);
        var ct = TestContext.Current.CancellationToken;

        var key = new RoleKey(Tenant, RoleId.New());

        Func<Task> act = () => purge
            ? store.PurgeAsync(key, 0, Now, ct)
            : store.RestoreAsync(key, 0, Now, ct);

        await act.Should()
            .ThrowAsync<UAuthNotFoundException>();

        (await store.GetAsync(key, ct))
            .Should().BeNull();
    }

    [Theory]
    [InlineData("rename")]
    [InlineData("add_permission")]
    [InlineData("remove_permission")]
    [InlineData("set_permissions")]
    public void DeletedRole_RejectsMutations(string operation)
    {
        var role = CreateRole("Administrators");

        var permission = new Permission("reports.read");

        role.AddPermission(permission, Now);

        role.MarkDeleted(Now.AddHours(1));

        var original = role.Snapshot();
        var changedAt = Now.AddHours(2);

        Action act = operation switch
        {
            "rename" => () => role.Rename(
                "Operators", changedAt),

            "add_permission" => () => role.AddPermission(
                new Permission("reports.export"), changedAt),

            "remove_permission" => () => role.RemovePermission(
                permission, changedAt),

            "set_permissions" => () => role.SetPermissions(
                [new Permission("reports.export")], changedAt),

            _ => throw new ArgumentOutOfRangeException(nameof(operation))
        };

        var exception = act.Should()
            .Throw<UAuthConflictException>();

        exception.Which.Code.Should().Be("role_deleted");

        role.Should().BeEquivalentTo(original);
    }

    // ---------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------

    protected static readonly DateTimeOffset Now = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    protected Role CreateRole(string name, TenantKey? tenant = null)
    {
        return Role.Create(
            RoleId.New(),
            tenant ?? Tenant,
            name,
            [],
            Now);
    }
}
