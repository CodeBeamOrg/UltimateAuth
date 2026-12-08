using AwesomeAssertions;
using CodeBeam.UltimateAuth.Authorization;
using CodeBeam.UltimateAuth.Authorization.Contracts;
using CodeBeam.UltimateAuth.Authorization.Reference;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.Extensions.Options;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public sealed class RoleServiceTests
{
    private static readonly DateTimeOffset Now = new(2026, 9, 21, 12, 0, 0, TimeSpan.Zero);

    // =========================================================
    // Create
    // =========================================================

    [Fact]
    public async Task CreateAsync_WhenValid_CreatesAndPersistsRole()
    {
        var f = new Fixture();
        var context = f.Context("roles.create");

        var permissions = new[]
        {
            Permission.From("users.read"),
            Permission.From("users.write")
        };

        Role? captured = null;

        f.RoleStore
            .Setup(x => x.AddAsync(
                It.IsAny<Role>(),
                It.IsAny<CancellationToken>()))
            .Callback<Role, CancellationToken>((role, _) => captured = role)
            .Returns(Task.CompletedTask);

        var result = await f.Sut.CreateAsync(
            context,
            "  Administrators  ",
            permissions, ct: TestContext.Current.CancellationToken);

        result.Should().BeSameAs(captured);

        captured.Should().NotBeNull();
        captured!.Tenant.Should().Be(context.ResourceTenant);
        captured.Name.Should().Be("Administrators");
        captured.NormalizedName.Should().Be("ADMINISTRATORS");
        captured.CreatedAt.Should().Be(Now);
        captured.Permissions.Should().BeEquivalentTo(permissions);

        f.RoleFactory.Verify(
            x => x.Create(context.ResourceTenant),
            Times.Once);
    }

    // =========================================================
    // Rename
    // =========================================================

    [Fact]
    public async Task RenameAsync_WhenRoleDoesNotExist_ThrowsNotFound()
    {
        var f = new Fixture();
        var context = f.Context("roles.rename");
        var roleId = RoleId.New();

        f.RoleStore
            .Setup(x => x.GetAsync(
                new RoleKey(context.ResourceTenant, roleId),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((Role?)null);

        var act = () => f.Sut.RenameAsync(
            context,
            roleId,
            "New Name");

        var exception = await act.Should()
            .ThrowAsync<UAuthNotFoundException>();

        exception.Which.Code.Should().Be("role_not_found");

        f.RoleStore.Verify(
            x => x.SaveAsync(
                It.IsAny<Role>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task RenameAsync_WhenRoleIsDeleted_ThrowsNotFound()
    {
        var f = new Fixture();
        var context = f.Context("roles.rename");
        var role = f.Role("Old Name", version: 4);

        role.MarkDeleted(Now.AddMinutes(-1));

        f.SetupGetRole(context, role);

        var act = () => f.Sut.RenameAsync(
            context,
            role.Id,
            "New Name");

        var exception = await act.Should()
            .ThrowAsync<UAuthNotFoundException>();

        exception.Which.Code.Should().Be("role_not_found");

        f.RoleStore.Verify(
            x => x.SaveAsync(
                It.IsAny<Role>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task RenameAsync_WhenValid_RenamesAndSavesWithOriginalVersion()
    {
        var f = new Fixture();
        var context = f.Context("roles.rename");
        var role = f.Role("Old Name", version: 7);

        f.SetupGetRole(context, role);

        f.RoleStore
            .Setup(x => x.SaveAsync(
                role,
                7,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await f.Sut.RenameAsync(
            context,
            role.Id,
            "  New Name  ", ct: TestContext.Current.CancellationToken);

        role.Name.Should().Be("New Name");
        role.NormalizedName.Should().Be("NEW NAME");
        role.UpdatedAt.Should().Be(Now);

        f.RoleStore.Verify(
            x => x.SaveAsync(
                role,
                7,
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    // =========================================================
    // Delete
    // =========================================================

    [Fact]
    public async Task DeleteAsync_WhenRoleDoesNotExist_ThrowsNotFound()
    {
        var f = new Fixture();
        var context = f.Context("roles.delete");
        var roleId = RoleId.New();

        f.RoleStore
            .Setup(x => x.GetAsync(
                new RoleKey(context.ResourceTenant, roleId),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((Role?)null);

        var act = () => f.Sut.DeleteAsync(context, roleId);

        var exception = await act.Should().ThrowAsync<UAuthNotFoundException>();

        exception.Which.Code.Should().Be("role_not_found");

        f.UserRoleStore.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task DeleteAsync_WhenValid_SoftDeletesRoleAndPreservesAssignments()
    {
        var f = new Fixture();
        var context = f.Context("roles.delete");
        var role = f.Role("Admin", version: 9);

        var key = new RoleKey(context.ResourceTenant, role.Id);

        f.SetupGetRole(context, role);

        f.RoleStore
            .Setup(x => x.DeleteAsync(
                key,
                9,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var result = await f.Sut.DeleteAsync(
            context,
            role.Id,
            TestContext.Current.CancellationToken);

        result.RoleId.Should().Be(role.Id);
        result.RemovedAssignments.Should().Be(0);
        result.DeletedAt.Should().Be(Now);

        f.RoleStore.Verify(
            x => x.DeleteAsync(
                key,
                9,
                Now,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.UserRoleStore.Verify(
            x => x.RemoveAssignmentsByRoleAsync(
                It.IsAny<RoleId>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.UserRoleFactory.Verify(
            x => x.Create(It.IsAny<TenantKey>()),
            Times.Never);

        f.UserRoleStore.VerifyNoOtherCalls();
    }

    // =========================================================
    // Set Permissions
    // =========================================================

    [Fact]
    public async Task SetPermissionsAsync_WhenRoleDoesNotExist_ThrowsNotFound()
    {
        var f = new Fixture();
        var context = f.Context("roles.permissions.set");
        var roleId = RoleId.New();

        f.RoleStore
            .Setup(x => x.GetAsync(
                new RoleKey(context.ResourceTenant, roleId),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((Role?)null);

        var act = () => f.Sut.SetPermissionsAsync(
            context,
            roleId,
            [Permission.From("users.read")]);

        var exception = await act.Should()
            .ThrowAsync<UAuthNotFoundException>();

        exception.Which.Code.Should().Be("role_not_found");
    }

    [Fact]
    public async Task SetPermissionsAsync_WhenRoleIsDeleted_ThrowsNotFound()
    {
        var f = new Fixture();
        var context = f.Context("roles.permissions.set");
        var role = f.Role("Admin", version: 3);

        role.MarkDeleted(Now.AddMinutes(-1));

        f.SetupGetRole(context, role);

        var act = () => f.Sut.SetPermissionsAsync(
            context,
            role.Id,
            [Permission.From("users.read")]);

        var exception = await act.Should()
            .ThrowAsync<UAuthNotFoundException>();

        exception.Which.Code.Should().Be("role_not_found");
    }

    [Fact]
    public async Task SetPermissionsAsync_WhenValid_UpdatesAndSavesWithOriginalVersion()
    {
        var f = new Fixture();
        var context = f.Context("roles.permissions.set");

        var role = f.Role("Admin", version: 12);

        f.SetupGetRole(context, role);

        f.RoleStore
            .Setup(x => x.SaveAsync(
                role,
                12,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var permissions = new[]
        {
        Permission.From("users.read")
    };

        await f.Sut.SetPermissionsAsync(
            context,
            role.Id,
            permissions, ct: TestContext.Current.CancellationToken);

        role.Permissions.Should().ContainSingle().Which.Should().Be(Permission.From("users.read"));

        role.UpdatedAt.Should().Be(Now);

        f.RoleStore.Verify(
            x => x.SaveAsync(
                role,
                12,
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    // =========================================================
    // Cancellation
    // =========================================================

    [Fact]
    public async Task CreateAsync_WhenAlreadyCancelled_ThrowsBeforeAccessExecution()
    {
        var f = new Fixture();
        var context = f.Context("roles.create");

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var act = () => f.Sut.CreateAsync(
            context,
            "Admin",
            null,
            cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        f.AccessOrchestrator.VerifyNoOtherCalls();
        f.RoleFactory.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RestoreAsync_WhenValid_RestoresRoleAndPreservesAssignments()
    {
        var f = new Fixture();
        var context = f.Context("roles.restore");

        var permissions = new[]
        {
        Permission.From("users.read"),
        Permission.From("reports.export")
    };

        var role = f.Role(
            "Admin",
            version: 7,
            permissions: permissions);

        var deletedAt = Now.AddMinutes(-30);

        role.MarkDeleted(deletedAt);

        var key = new RoleKey(
            context.ResourceTenant,
            role.Id);

        f.SetupGetRole(context, role);

        f.RoleStore
            .Setup(x => x.RestoreAsync(
                key,
                7,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.RestoreAsync(context, role.Id, ct);

        f.RoleStore.Verify(
            x => x.GetAsync(key, ct),
            Times.Once);

        f.RoleStore.Verify(
            x => x.RestoreAsync(key, 7, Now, ct),
            Times.Once);

        f.RoleFactory.Verify(
            x => x.Create(context.ResourceTenant),
            Times.Once);

        f.AtomicExecutor.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                ct),
            Times.Once);

        f.AccessOrchestrator.Verify(
            x => x.ExecuteAsync(
                context,
                It.IsAny<AccessCommand>(),
                ct),
            Times.Once);

        // The service delegates lifecycle mutation to the store.
        role.Name.Should().Be("Admin");
        role.NormalizedName.Should().Be("ADMIN");
        role.Permissions.Should().BeEquivalentTo(permissions);
        role.DeletedAt.Should().Be(deletedAt);
        role.Version.Should().Be(7);

        f.RoleStore.VerifyNoOtherCalls();
        f.UserRoleStore.VerifyNoOtherCalls();
        f.UserRoleFactory.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenRoleDoesNotExist_ThrowsNotFound(bool purge)
    {
        var f = new Fixture();

        var context = f.Context(
            purge ? "roles.purge" : "roles.restore");

        var roleId = RoleId.New();

        var key = new RoleKey(
            context.ResourceTenant,
            roleId);

        f.RoleStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((Role?)null);

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeAsync(context, roleId, ct)
            : f.Sut.RestoreAsync(context, roleId, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthNotFoundException>();

        exception.Which.Code.Should().Be("role_not_found");

        f.RoleStore.Verify(
            x => x.GetAsync(key, ct),
            Times.Once);

        f.RoleStore.VerifyNoOtherCalls();
        f.UserRoleStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenRoleIsNotDeleted_ThrowsConflict(bool purge)
    {
        var f = new Fixture();

        f.ServerOptions.SoftDelete.MinimumPurgeAge =
            TimeSpan.Zero;

        var context = f.Context(
            purge ? "roles.purge" : "roles.restore");

        var role = f.Role("Admin", version: 4);

        var key = new RoleKey(
            context.ResourceTenant,
            role.Id);

        f.SetupGetRole(context, role);

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeAsync(context, role.Id, ct)
            : f.Sut.RestoreAsync(context, role.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should()
            .Be("entity_not_deleted");

        f.RoleStore.Verify(
            x => x.GetAsync(key, ct),
            Times.Once);

        f.RoleStore.VerifyNoOtherCalls();
        f.UserRoleStore.VerifyNoOtherCalls();

        role.IsDeleted.Should().BeFalse();
        role.Version.Should().Be(4);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(30)]
    [InlineData(90)]
    public async Task PurgeAsync_WhenRetentionBoundaryReached_RemovesAssignmentsBeforeRole(int minimumAgeDays)
    {
        var f = new Fixture();

        var minimumAge = TimeSpan.FromDays(minimumAgeDays);

        f.ServerOptions.SoftDelete.MinimumPurgeAge =
            minimumAge;

        var context = f.Context("roles.purge");

        var role = f.Role("Admin", version: 9);

        var cutoff = Now - minimumAge;

        role.MarkDeleted(cutoff);

        var key = new RoleKey(
            context.ResourceTenant,
            role.Id);

        var sequence = new MockSequence();

        f.RoleStore
            .InSequence(sequence)
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(role);

        f.UserRoleStore
            .InSequence(sequence)
            .Setup(x => x.RemoveAssignmentsByRoleAsync(
                role.Id,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        f.RoleStore
            .InSequence(sequence)
            .Setup(x => x.PurgeAsync(
                key,
                9,
                cutoff,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.PurgeAsync(context, role.Id, ct);

        f.RoleStore.Verify(
            x => x.GetAsync(key, ct),
            Times.Once);

        f.UserRoleStore.Verify(
            x => x.RemoveAssignmentsByRoleAsync(role.Id, ct),
            Times.Once);

        f.RoleStore.Verify(
            x => x.PurgeAsync(key, 9, cutoff, ct),
            Times.Once);

        f.RoleFactory.Verify(
            x => x.Create(context.ResourceTenant),
            Times.Once);

        f.UserRoleFactory.Verify(
            x => x.Create(context.ResourceTenant),
            Times.Once);

        f.AtomicExecutor.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                ct),
            Times.Once);

        f.AccessOrchestrator.Verify(
            x => x.ExecuteAsync(
                context,
                It.IsAny<AccessCommand>(),
                ct),
            Times.Once);

        f.RoleStore.VerifyNoOtherCalls();
        f.UserRoleStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(29)]
    public async Task PurgeAsync_WhenRetentionPeriodNotElapsed_PreservesAssignments(int deletedDaysAgo)
    {
        var f = new Fixture();

        f.ServerOptions.SoftDelete.MinimumPurgeAge =
            TimeSpan.FromDays(30);

        var context = f.Context("roles.purge");

        var role = f.Role("Admin", version: 5);

        var deletedAt = Now.AddDays(-deletedDaysAgo);

        role.MarkDeleted(deletedAt);

        var key = new RoleKey(
            context.ResourceTenant,
            role.Id);

        f.SetupGetRole(context, role);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.PurgeAsync(
            context, role.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should()
            .Be("purge_retention_period_not_elapsed");

        f.RoleStore.Verify(
            x => x.GetAsync(key, ct),
            Times.Once);

        f.RoleStore.VerifyNoOtherCalls();
        f.UserRoleStore.VerifyNoOtherCalls();

        role.IsDeleted.Should().BeTrue();
        role.DeletedAt.Should().Be(deletedAt);
        role.Version.Should().Be(5);
    }

    [Fact]
    public async Task PurgeAsync_WhenAssignmentRemovalFails_DoesNotPurgeRole()
    {
        var f = new Fixture();

        f.ServerOptions.SoftDelete.MinimumPurgeAge =
            TimeSpan.Zero;

        var context = f.Context("roles.purge");

        var role = f.Role("Admin", version: 6);

        role.MarkDeleted(Now.AddMinutes(-10));

        var key = new RoleKey(
            context.ResourceTenant,
            role.Id);

        f.SetupGetRole(context, role);

        var failure = new InvalidOperationException(
            "simulated_assignment_removal_failure");

        f.UserRoleStore
            .Setup(x => x.RemoveAssignmentsByRoleAsync(
                role.Id,
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(failure);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.PurgeAsync(
            context, role.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<InvalidOperationException>();

        exception.Which.Should().BeSameAs(failure);

        f.UserRoleStore.Verify(
            x => x.RemoveAssignmentsByRoleAsync(
                role.Id, ct),
            Times.Once);

        f.RoleStore.Verify(
            x => x.GetAsync(key, ct),
            Times.Once);

        f.RoleStore.VerifyNoOtherCalls();
        f.UserRoleStore.VerifyNoOtherCalls();

        f.AtomicExecutor.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                ct),
            Times.Once);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenStoreReportsConcurrencyConflict_PropagatesFailure(bool purge)
    {
        var f = new Fixture();

        f.ServerOptions.SoftDelete.MinimumPurgeAge =
            TimeSpan.Zero;

        var context = f.Context(
            purge ? "roles.purge" : "roles.restore");

        var role = f.Role("Admin", version: 4);

        role.MarkDeleted(Now.AddMinutes(-10));

        var key = new RoleKey(
            context.ResourceTenant,
            role.Id);

        f.SetupGetRole(context, role);

        var failure = new UAuthConcurrencyException(
            "entity_concurrency_conflict");

        if (purge)
        {
            f.UserRoleStore
                .Setup(x => x.RemoveAssignmentsByRoleAsync(
                    role.Id,
                    It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);

            f.RoleStore
                .Setup(x => x.PurgeAsync(
                    key,
                    4,
                    Now,
                    It.IsAny<CancellationToken>()))
                .ThrowsAsync(failure);
        }
        else
        {
            f.RoleStore
                .Setup(x => x.RestoreAsync(
                    key,
                    4,
                    Now,
                    It.IsAny<CancellationToken>()))
                .ThrowsAsync(failure);
        }

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeAsync(context, role.Id, ct)
            : f.Sut.RestoreAsync(context, role.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();

        exception.Which.Should().BeSameAs(failure);

        f.AtomicExecutor.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                ct),
            Times.Once);

        f.RoleStore.Verify(
            x => x.GetAsync(key, ct),
            Times.Once);

        if (purge)
        {
            f.UserRoleStore.Verify(
                x => x.RemoveAssignmentsByRoleAsync(
                    role.Id, ct),
                Times.Once);

            f.RoleStore.Verify(
                x => x.PurgeAsync(key, 4, Now, ct),
                Times.Once);
        }
        else
        {
            f.RoleStore.Verify(
                x => x.RestoreAsync(key, 4, Now, ct),
                Times.Once);
        }

        f.RoleStore.VerifyNoOtherCalls();
        f.UserRoleStore.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RestoreAsync_WhenStoreReportsConflict_PropagatesFailure()
    {
        var f = new Fixture();

        var context = f.Context("roles.restore");

        var role = f.Role("Admin", version: 3);

        role.MarkDeleted(Now.AddMinutes(-10));

        var key = new RoleKey(
            context.ResourceTenant,
            role.Id);

        f.SetupGetRole(context, role);

        var failure = new UAuthConflictException(
            "role_name_conflict");

        f.RoleStore
            .Setup(x => x.RestoreAsync(
                key,
                3,
                Now,
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(failure);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.RestoreAsync(
            context, role.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Should().BeSameAs(failure);

        f.RoleStore.Verify(
            x => x.GetAsync(key, ct),
            Times.Once);

        f.RoleStore.Verify(
            x => x.RestoreAsync(key, 3, Now, ct),
            Times.Once);

        f.RoleStore.VerifyNoOtherCalls();
        f.UserRoleStore.VerifyNoOtherCalls();
        f.UserRoleFactory.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task DeleteAsync_WhenAlreadyDeleted_PreservesOriginalDeletionTimestamp()
    {
        var f = new Fixture();

        var context = f.Context("roles.delete");

        var role = f.Role("Admin", version: 8);

        var deletedAt = Now.AddMinutes(-30);

        role.MarkDeleted(deletedAt);

        var key = new RoleKey(
            context.ResourceTenant,
            role.Id);

        f.SetupGetRole(context, role);

        f.RoleStore
            .Setup(x => x.DeleteAsync(
                key,
                8,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var ct = TestContext.Current.CancellationToken;

        var result = await f.Sut.DeleteAsync(
            context, role.Id, ct);

        result.RoleId.Should().Be(role.Id);
        result.RemovedAssignments.Should().Be(0);
        result.DeletedAt.Should().Be(deletedAt);

        f.RoleStore.Verify(
            x => x.GetAsync(key, ct),
            Times.Once);

        f.RoleStore.Verify(
            x => x.DeleteAsync(key, 8, Now, ct),
            Times.Once);

        f.RoleStore.VerifyNoOtherCalls();
        f.UserRoleStore.VerifyNoOtherCalls();
        f.UserRoleFactory.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenAccessDenied_DoesNotExecuteCommand(bool purge)
    {
        var f = new Fixture();

        var context = f.Context(
            purge ? "roles.purge" : "roles.restore");

        f.AccessOrchestrator
            .Setup(x => x.ExecuteAsync(
                context,
                It.IsAny<AccessCommand>(),
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(new UnauthorizedAccessException());

        var roleId = RoleId.New();

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeAsync(context, roleId, ct)
            : f.Sut.RestoreAsync(context, roleId, ct);

        await act.Should()
            .ThrowAsync<UnauthorizedAccessException>();

        f.AtomicExecutor.VerifyNoOtherCalls();
        f.RoleFactory.VerifyNoOtherCalls();
        f.UserRoleFactory.VerifyNoOtherCalls();
        f.RoleStore.VerifyNoOtherCalls();
        f.UserRoleStore.VerifyNoOtherCalls();
        f.Clock.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenCancelled_DoesNotExecuteCommand(bool purge)
    {
        var f = new Fixture();

        var context = f.Context(
            purge ? "roles.purge" : "roles.restore");

        var roleId = RoleId.New();

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Func<Task> act = () => purge
            ? f.Sut.PurgeAsync(context, roleId, cts.Token)
            : f.Sut.RestoreAsync(context, roleId, cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        f.AccessOrchestrator.VerifyNoOtherCalls();
        f.AtomicExecutor.VerifyNoOtherCalls();
        f.RoleFactory.VerifyNoOtherCalls();
        f.UserRoleFactory.VerifyNoOtherCalls();
        f.RoleStore.VerifyNoOtherCalls();
        f.UserRoleStore.VerifyNoOtherCalls();
        f.Clock.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(SoftDeleteFilter.ExcludeDeleted)]
    [InlineData(SoftDeleteFilter.IncludeDeleted)]
    [InlineData(SoftDeleteFilter.OnlyDeleted)]
    public async Task QueryAsync_ForwardsQueryAndReturnsStoreResult(SoftDeleteFilter deletionFilter)
    {
        var f = new Fixture();

        var context = f.Context("roles.list");

        var query = new RoleQuery
        {
            Search = "admin",
            DeletionFilter = deletionFilter,
            PageNumber = 2,
            PageSize = 25,
            SortBy = "name",
            Descending = true
        };

        var active = f.Role("Admin");
        var deleted = f.Role("Super Admin");

        deleted.MarkDeleted(Now.AddMinutes(-10));

        Role[] roles = deletionFilter switch
        {
            SoftDeleteFilter.ExcludeDeleted => [active],
            SoftDeleteFilter.IncludeDeleted => [active, deleted],
            SoftDeleteFilter.OnlyDeleted => [deleted],

            _ => throw new ArgumentOutOfRangeException(
                nameof(deletionFilter))
        };

        var expected = new PagedResult<Role>(
            roles,
            totalCount: 42,
            pageNumber: 2,
            pageSize: 25,
            sortBy: "name",
            descending: true);

        f.RoleStore
            .Setup(x => x.QueryAsync(
                query,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(expected);

        var ct = TestContext.Current.CancellationToken;

        var result = await f.Sut.QueryAsync(
            context, query, ct);

        result.Should().BeSameAs(expected);

        f.RoleFactory.Verify(
            x => x.Create(context.ResourceTenant),
            Times.Once);

        f.RoleStore.Verify(
            x => x.QueryAsync(query, ct),
            Times.Once);

        f.RoleStore.VerifyNoOtherCalls();
        f.UserRoleStore.VerifyNoOtherCalls();
        f.AtomicExecutor.VerifyNoOtherCalls();
    }

    // =========================================================
    // Fixture
    // =========================================================

    private sealed class Fixture
    {
        public Mock<IAccessOrchestrator> AccessOrchestrator { get; }
            = new(MockBehavior.Strict);

        public Mock<IRoleStoreFactory> RoleFactory { get; }
            = new(MockBehavior.Strict);

        public Mock<IRoleStore> RoleStore { get; }
            = new(MockBehavior.Strict);

        public Mock<IUserRoleStoreFactory> UserRoleFactory { get; }
            = new(MockBehavior.Strict);

        public Mock<IUserRoleStore> UserRoleStore { get; }
            = new(MockBehavior.Strict);

        public Mock<IUAuthAtomicExecutor> AtomicExecutor { get; }
            = new(MockBehavior.Strict);

        public Mock<IClock> Clock { get; }
            = new(MockBehavior.Strict);

        public UAuthServerOptions ServerOptions { get; } = new();

        public RoleService Sut { get; }

        public Fixture()
        {
            Clock
                .SetupGet(x => x.UtcNow)
                .Returns(Now);

            // AccessOrchestrator is deliberately transparent here.
            // RoleService behavior is the subject under test.
            AccessOrchestrator
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<AccessContext>(),
                    It.IsAny<AccessCommand>(),
                    It.IsAny<CancellationToken>()))
                .Returns<AccessContext, AccessCommand, CancellationToken>(
                    async (_, command, ct) =>
                        await command.ExecuteAsync(ct));

            AccessOrchestrator
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<AccessContext>(),
                    It.IsAny<AccessCommand<Role>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<AccessContext, AccessCommand<Role>, CancellationToken>(
                    async (_, command, ct) =>
                        await command.ExecuteAsync(ct));

            AccessOrchestrator
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<AccessContext>(),
                    It.IsAny<AccessCommand<RoleDeleteResult>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<AccessContext, AccessCommand<RoleDeleteResult>, CancellationToken>(
                    async (_, command, ct) =>
                        await command.ExecuteAsync(ct));

            AccessOrchestrator
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<AccessContext>(),
                    It.IsAny<AccessCommand<PagedResult<Role>>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<AccessContext, AccessCommand<PagedResult<Role>>, CancellationToken>(
                    async (_, command, ct) =>
                        await command.ExecuteAsync(ct));

            // Transaction behavior is covered by integration tests.
            AtomicExecutor
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<Func<CancellationToken, Task>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<Func<CancellationToken, Task>, CancellationToken>(
                    (operation, ct) => operation(ct));

            RoleFactory
                .Setup(x => x.Create(It.IsAny<TenantKey>()))
                .Returns(RoleStore.Object);

            UserRoleFactory
                .Setup(x => x.Create(It.IsAny<TenantKey>()))
                .Returns(UserRoleStore.Object);

            Sut = new RoleService(
                AccessOrchestrator.Object,
                RoleFactory.Object,
                UserRoleFactory.Object,
                AtomicExecutor.Object,
                Options.Create(ServerOptions),
                Clock.Object);
        }

        public AccessContext Context(string action)
            => TestAccessContext.WithAction(action);

        public Role Role(
            string name,
            long version = 0,
            IEnumerable<Permission>? permissions = null)
        {
            var role = global::CodeBeam.UltimateAuth.Authorization.Role.Create(
                RoleId.New(),
                TenantKey.Single,
                name,
                permissions,
                Now.AddHours(-1));

            role.Version = version;

            return role;
        }

        public void SetupGetRole(
            AccessContext context,
            Role role)
        {
            RoleStore
                .Setup(x => x.GetAsync(
                    new RoleKey(context.ResourceTenant, role.Id),
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(role);
        }
    }
}
