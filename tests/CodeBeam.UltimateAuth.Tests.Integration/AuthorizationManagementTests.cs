using CodeBeam.UltimateAuth.Authorization;
using CodeBeam.UltimateAuth.Authorization.Contracts;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Tests.Integration.Helpers;
using CodeBeam.UltimateAuth.Tests.Integration.Infrastructure;
using AwesomeAssertions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using System.Net;
using System.Net.Http.Json;

namespace CodeBeam.UltimateAuth.Tests.Integration;

public sealed class AuthorizationManagementTests
{
    private const string AdminBase = "/auth/admin/authorization";
    private const string SelfBase = "/auth/me/authorization";

    // --------------------------------------------------
    // Route / Request consistency
    // --------------------------------------------------

    [Fact]
    public async Task AssignRole_TargetMismatch_ShouldRejectWithoutMutation()
    {
        using var factory = NewFactory();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var target = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var other = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await GrantAsync(factory, admin, UAuthActions.Authorization.Roles.AssignAdmin);

        var role = await SeedRoleAsync(factory);

        using var client = await AuthenticatedClientAsync(factory, admin);

        using var response = await CsrfTestClient.PostJsonAsync(client,
            UserRolesUrl(target.UserKey, "assign"),
            new AssignRoleRequest
            {
                UserKey = other.UserKey,
                RoleName = role.Name
            });

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        (await HasRoleAsync(factory, target.UserKey, role.Id))
            .Should().BeFalse();

        (await HasRoleAsync(factory, other.UserKey, role.Id))
            .Should().BeFalse();
    }

    [Fact]
    public async Task RemoveRole_TargetMismatch_ShouldRejectWithoutMutation()
    {
        using var factory = NewFactory();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var target = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var other = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await GrantAsync(factory, admin,
            UAuthActions.Authorization.Roles.RemoveAdmin);

        var role = await SeedRoleAsync(factory);

        await SeedAssignmentAsync(factory, target.UserKey, role.Id);
        await SeedAssignmentAsync(factory, other.UserKey, role.Id);

        using var client = await AuthenticatedClientAsync(factory, admin);

        using var response = await client.PostAsJsonAsync(
            UserRolesUrl(target.UserKey, "remove"),
            new RemoveRoleRequest
            {
                UserKey = other.UserKey,
                RoleName = role.Name
            }, cancellationToken: TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        (await HasRoleAsync(factory, target.UserKey, role.Id))
            .Should().BeTrue();

        (await HasRoleAsync(factory, other.UserKey, role.Id))
            .Should().BeTrue();
    }

    [Fact]
    public async Task RenameRole_TargetMismatch_ShouldRejectBothTargets()
    {
        using var factory = NewFactory();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await GrantAsync(factory, admin,
            UAuthActions.Authorization.Roles.RenameAdmin);

        var target = await SeedRoleAsync(factory);
        var other = await SeedRoleAsync(factory);

        using var client = await AuthenticatedClientAsync(factory, admin);

        using var response = await client.PostAsJsonAsync(
            RoleUrl(target.Id, "rename"),
            new RenameRoleRequest
            {
                Id = other.Id,
                Name = "unexpected-name"
            }, cancellationToken: TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        (await ReadRoleAsync(factory, target.Id))!
            .Name.Should().Be(target.Name);

        (await ReadRoleAsync(factory, other.Id))!
            .Name.Should().Be(other.Name);
    }

    [Fact]
    public async Task SetPermissions_TargetMismatch_ShouldNotModifyEitherRole()
    {
        using var factory = NewFactory();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await GrantAsync(factory, admin,
            UAuthActions.Authorization.Roles.SetPermissionsAdmin);

        var target = await SeedRoleAsync(factory);
        var other = await SeedRoleAsync(factory);

        using var client = await AuthenticatedClientAsync(factory, admin);

        using var response = await client.PostAsJsonAsync(
            RoleUrl(target.Id, "permissions"),
            new SetRolePermissionsRequest
            {
                RoleId = other.Id,
                Permissions = [Permission.From("test.resource.write")]
            }, cancellationToken: TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        (await ReadRoleAsync(factory, target.Id))!
            .Permissions.Should().BeEmpty();

        (await ReadRoleAsync(factory, other.Id))!
            .Permissions.Should().BeEmpty();
    }

    [Fact]
    public async Task DeleteRole_TargetMismatch_ShouldPreserveBothRoles()
    {
        using var factory = NewFactory();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await GrantAsync(factory, admin,
            UAuthActions.Authorization.Roles.DeleteAdmin);

        var target = await SeedRoleAsync(factory);
        var other = await SeedRoleAsync(factory);

        using var client = await AuthenticatedClientAsync(factory, admin);

        using var response = await client.PostAsJsonAsync(
            RoleUrl(target.Id, "delete"),
            new DeleteRoleRequest
            {
                Id = other.Id
            }, cancellationToken: TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        (await ReadRoleAsync(factory, target.Id))
            .Should().NotBeNull();

        (await ReadRoleAsync(factory, other.Id))
            .Should().NotBeNull();
    }

    // --------------------------------------------------
    // Role management - successful operations
    // --------------------------------------------------

    [Fact]
    public async Task CreateRole_ValidRequest_ShouldPersistRole()
    {
        using var factory = NewFactory();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await GrantAsync(factory, admin,
            UAuthActions.Authorization.Roles.CreateAdmin);

        var name = UniqueRoleName();
        var permission = Permission.From("test.resource.read");

        using var client = await AuthenticatedClientAsync(factory, admin);

        using var response = await CsrfTestClient.PostJsonAsync(client,
            $"{AdminBase}/roles/create",
            new CreateRoleRequest
            {
                Name = name,
                Permissions = [permission]
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var stored = await FindRoleByNameAsync(factory, name);

        stored.Should().NotBeNull();
        stored!.Name.Should().Be(name);
        stored.Permissions.Should().Contain(permission);
    }

    [Fact]
    public async Task RenameRole_ValidRequest_ShouldPersistNewName()
    {
        using var factory = NewFactory();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await GrantAsync(factory, admin,
            UAuthActions.Authorization.Roles.RenameAdmin);

        var role = await SeedRoleAsync(factory);
        var newName = UniqueRoleName();

        using var client = await AuthenticatedClientAsync(factory, admin);

        using var response = await CsrfTestClient.PostJsonAsync(
            client,
            RoleUrl(role.Id, "rename"),
            new RenameRoleRequest
            {
                Id = role.Id,
                Name = newName
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var stored = await ReadRoleAsync(factory, role.Id);

        stored.Should().NotBeNull();
        stored!.Name.Should().Be(newName);
        stored.NormalizedName.Should()
            .Be(newName.ToUpperInvariant());
    }

    [Fact]
    public async Task SetPermissions_ValidRequest_ShouldReplacePermissions()
    {
        using var factory = NewFactory();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await GrantAsync(
            factory,
            admin,
            UAuthActions.Authorization.Roles.SetPermissionsAdmin);

        var oldPermission = Permission.From("test.old.read");

        var newPermission = Permission.From(
            UAuthActions.Authorization.Roles.AssignAdmin);

        var role = await SeedRoleAsync(factory, [oldPermission]);

        using var client = await AuthenticatedClientAsync(factory, admin);

        using var response = await CsrfTestClient.PostJsonAsync(
            client,
            RoleUrl(role.Id, "permissions"),
            new SetRolePermissionsRequest
            {
                RoleId = role.Id,
                Permissions = [newPermission]
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var stored = await ReadRoleAsync(factory, role.Id);

        stored.Should().NotBeNull();

        stored!.Permissions.Should().NotBeEmpty();

        stored.Permissions.Should().NotContain(oldPermission);

        var normalized = PermissionNormalizer.Normalize(
            [newPermission],
            UAuthPermissionCatalog.GetAdminPermissions());

        stored.Permissions.Should().BeEquivalentTo(normalized);
    }

    [Fact]
    public async Task AssignRole_ValidRequest_ShouldPersistAssignment()
    {
        using var factory = NewFactory();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var target = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await GrantAsync(factory, admin,
            UAuthActions.Authorization.Roles.AssignAdmin);

        var role = await SeedRoleAsync(factory);

        using var client = await AuthenticatedClientAsync(factory, admin);

        using var response = await CsrfTestClient.PostJsonAsync(client,
            UserRolesUrl(target.UserKey, "assign"),
            new AssignRoleRequest
            {
                UserKey = target.UserKey,
                RoleName = role.Name
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        (await HasRoleAsync(factory, target.UserKey, role.Id))
            .Should().BeTrue();
    }

    [Fact]
    public async Task RemoveRole_ValidRequest_ShouldRemoveAssignment()
    {
        using var factory = NewFactory();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var target = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await GrantAsync(factory, admin,
            UAuthActions.Authorization.Roles.RemoveAdmin);

        var role = await SeedRoleAsync(factory);

        await SeedAssignmentAsync(factory, target.UserKey, role.Id);

        using var client = await AuthenticatedClientAsync(factory, admin);

        using var response = await CsrfTestClient.PostJsonAsync(
            client,
            UserRolesUrl(target.UserKey, "remove"),
            new RemoveRoleRequest
            {
                UserKey = target.UserKey,
                RoleName = role.Name
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        (await HasRoleAsync(factory, target.UserKey, role.Id))
            .Should().BeFalse();
    }

    [Fact]
    public async Task DeleteRole_ValidRequest_ShouldPreserveAssignmentsAndRemoveEffectivePermissions()
    {
        using var factory = NewFactory();

        var ct = TestContext.Current.CancellationToken;

        var admin = await factory.CreateLoginUserAsync(ct: ct);
        var target = await factory.CreateLoginUserAsync(ct: ct);

        await GrantAsync(
            factory,
            admin,
            UAuthActions.Authorization.Roles.DeleteAdmin);

        var permission = Permission.From("reports.export");

        var role = await SeedRoleAsync(
            factory,
            [permission]);

        await SeedAssignmentAsync(
            factory,
            target.UserKey,
            role.Id);

        using var adminClient = await AuthenticatedClientAsync(
            factory,
            admin);

        using var targetClient = await AuthenticatedClientAsync(
            factory,
            target);

        using (var before = await CsrfTestClient.PostJsonAsync(
            targetClient,
            $"{SelfBase}/permissions/get",
            new { }))
        {
            before.StatusCode.Should().Be(HttpStatusCode.OK);

            var result = await before.Content
                .ReadFromJsonAsync<UserPermissionsResult>(
                    cancellationToken: ct);

            result.Should().NotBeNull();
            result!.Permissions.Should().Contain(permission);
        }

        var deletedAt = factory.Clock.UtcNow;

        using var response = await CsrfTestClient.PostJsonAsync(
            adminClient,
            RoleUrl(role.Id, "delete"),
            new DeleteRoleRequest
            {
                Id = role.Id
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        // Soft deletion must preserve existing assignments.
        (await HasRoleAsync(factory, target.UserKey, role.Id))
            .Should().BeTrue();

        // The role must remain persisted as soft deleted.
        var stored = await ReadRoleAsync(factory, role.Id);

        stored.Should().NotBeNull();
        stored!.IsDeleted.Should().BeTrue();
        stored.DeletedAt.Should().Be(deletedAt);
        stored.Version.Should().Be(role.Version + 1);

        // Role permissions must remain available for restoration.
        stored.Permissions.Should().Contain(permission);

        // Deleted roles must not grant effective permissions.
        using (var after = await CsrfTestClient.PostJsonAsync(
            targetClient,
            $"{SelfBase}/permissions/get",
            new { }))
        {
            after.StatusCode.Should().Be(HttpStatusCode.OK);

            var result = await after.Content
                .ReadFromJsonAsync<UserPermissionsResult>(
                    cancellationToken: ct);

            result.Should().NotBeNull();
            result!.Permissions.Should().NotContain(permission);
        }
    }

    // --------------------------------------------------
    // Queries
    // --------------------------------------------------

    [Fact]
    public async Task GetUserRoles_ShouldReturnAssignedRole()
    {
        using var factory = NewFactory();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var target = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await GrantAsync(factory, admin,
            UAuthActions.Authorization.Roles.GetAdmin);

        var role = await SeedRoleAsync(factory);

        await SeedAssignmentAsync(factory, target.UserKey, role.Id);

        using var client = await AuthenticatedClientAsync(factory, admin);

        using var response = await client.PostAsJsonAsync(
            UserRolesUrl(target.UserKey, "get"),
            new RoleQuery(), cancellationToken: TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content
            .ReadFromJsonAsync<UserRolesGetResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.UserKey.Should().Be(target.UserKey);
        result.Roles.Items.Should()
            .Contain(x => x.RoleId == role.Id);
    }

    [Fact]
    public async Task GetMyRoles_ShouldReturnOwnRole()
    {
        using var factory = NewFactory();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var role = await SeedRoleAsync(factory);

        await SeedAssignmentAsync(factory, user.UserKey, role.Id);

        using var client = await AuthenticatedClientAsync(factory, user);

        using var response = await client.PostAsJsonAsync(
            $"{SelfBase}/roles/get",
            new RoleQuery(), cancellationToken: TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content
            .ReadFromJsonAsync<UserRolesGetResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.UserKey.Should().Be(user.UserKey);
        result.Roles.Items.Should()
            .Contain(x => x.RoleId == role.Id);
    }

    [Fact]
    public async Task QueryRoles_ShouldReturnCreatedRole()
    {
        using var factory = NewFactory();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await GrantAsync(
            factory,
            admin,
            UAuthActions.Authorization.Roles.QueryAdmin);

        var role = await SeedRoleAsync(factory);

        using var client = await AuthenticatedClientAsync(factory, admin);

        using var response = await client.PostAsJsonAsync(
            $"{AdminBase}/roles/query",
            new RoleQuery(), cancellationToken: TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content
            .ReadFromJsonAsync<PagedResult<RoleInfo>>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();

        result!.Items.Should().ContainSingle(
            x => x.Id == role.Id && x.Name == role.Name);
    }

    // --------------------------------------------------
    // Authentication and authorization
    // --------------------------------------------------

    [Fact]
    public async Task AssignRole_Anonymous_ShouldReject()
    {
        using var factory = NewFactory();

        var target = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var role = await SeedRoleAsync(factory);

        using var client = CreateClient(factory);

        using var response = await CsrfTestClient.PostJsonAsync(client,
            UserRolesUrl(target.UserKey, "assign"),
            new AssignRoleRequest
            {
                UserKey = target.UserKey,
                RoleName = role.Name
            });

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        (await HasRoleAsync(factory, target.UserKey, role.Id))
            .Should().BeFalse();
    }

    [Fact]
    public async Task AssignRole_WithoutPermission_ShouldNotMutate()
    {
        using var factory = NewFactory();

        var actor = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var target = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var role = await SeedRoleAsync(factory);

        using var client = await AuthenticatedClientAsync(factory, actor);

        using var response = await CsrfTestClient.PostJsonAsync(client,
            UserRolesUrl(target.UserKey, "assign"),
            new AssignRoleRequest
            {
                UserKey = target.UserKey,
                RoleName = role.Name
            });

        response.IsSuccessStatusCode.Should().BeFalse();

        (await HasRoleAsync(factory, target.UserKey, role.Id))
            .Should().BeFalse();
    }

    [Fact]
    public async Task CreateRole_WithoutPermission_ShouldNotCreateRole()
    {
        using var factory = NewFactory();

        var actor = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var name = UniqueRoleName();

        using var client = await AuthenticatedClientAsync(factory, actor);

        using var response = await CsrfTestClient.PostJsonAsync(client,
            $"{AdminBase}/roles/create",
            new CreateRoleRequest
            {
                Name = name,
                Permissions = []
            });

        response.IsSuccessStatusCode.Should().BeFalse();

        (await FindRoleByNameAsync(factory, name))
            .Should().BeNull();
    }

    [Fact]
    public async Task AuthorizationCheck_WithPermission_ShouldAllow()
    {
        using var factory = NewFactory();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await GrantAsync(
            factory,
            user,
            UAuthActions.Authorization.Roles.QueryAdmin);

        using var client = await AuthenticatedClientAsync(factory, user);

        using var response = await CsrfTestClient.PostJsonAsync(client,
            $"{SelfBase}/check",
            new AuthorizationCheckRequest
            {
                Action = UAuthActions.Authorization.Roles.QueryAdmin,
                Resource = "authorization.roles"
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content
            .ReadFromJsonAsync<AuthorizationResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.IsAllowed.Should().BeTrue();
    }

    [Fact]
    public async Task AuthorizationCheck_WithoutPermission_ShouldReturnDenial()
    {
        using var factory = NewFactory();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = await AuthenticatedClientAsync(factory, user);

        using var response = await CsrfTestClient.PostJsonAsync(client,
            $"{SelfBase}/check",
            new AuthorizationCheckRequest
            {
                Action = UAuthActions.Authorization.Roles.QueryAdmin,
                Resource = "authorization.roles"
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content
            .ReadFromJsonAsync<AuthorizationResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.IsAllowed.Should().BeFalse();
        result.RequiresReauthentication.Should().BeFalse();
    }

    [Fact]
    public async Task AssignRole_ServiceTargetMismatch_ShouldReject()
    {
        using var factory = NewFactory();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var authorizedTarget = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var other = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await GrantAsync(
            factory,
            admin,
            UAuthActions.Authorization.Roles.AssignAdmin);

        var role = await SeedRoleAsync(factory);

        var context = TestAccessContext.ForTargetUser(
            admin.UserKey,
            authorizedTarget.UserKey,
            UAuthActions.Authorization.Roles.AssignAdmin,
            resource: "authorization.roles");

        using var scope = factory.Services.CreateScope();

        var service = scope.ServiceProvider
            .GetRequiredService<IUserRoleService>();

        Func<Task> act = () => service.AssignAsync(
            context,
            other.UserKey,
            role.Name);

        await act.Should().ThrowAsync<UAuthAuthorizationException>();

        (await HasRoleAsync(factory, authorizedTarget.UserKey, role.Id))
            .Should().BeFalse();

        (await HasRoleAsync(factory, other.UserKey, role.Id))
            .Should().BeFalse();
    }

    [Fact]
    public async Task RemoveRole_ServiceTargetMismatch_ShouldReject()
    {
        using var factory = NewFactory();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var authorizedTarget = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var other = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await GrantAsync(
            factory,
            admin,
            UAuthActions.Authorization.Roles.RemoveAdmin);

        var role = await SeedRoleAsync(factory);

        await SeedAssignmentAsync(
            factory,
            authorizedTarget.UserKey,
            role.Id);

        await SeedAssignmentAsync(
            factory,
            other.UserKey,
            role.Id);

        var context = TestAccessContext.ForTargetUser(
            admin.UserKey,
            authorizedTarget.UserKey,
            UAuthActions.Authorization.Roles.RemoveAdmin,
            resource: "authorization.roles");

        using var scope = factory.Services.CreateScope();

        var service = scope.ServiceProvider
            .GetRequiredService<IUserRoleService>();

        Func<Task> act = () => service.RemoveAsync(
            context,
            other.UserKey,
            role.Name);

        await act.Should().ThrowAsync<UAuthAuthorizationException>();

        (await HasRoleAsync(factory, authorizedTarget.UserKey, role.Id))
            .Should().BeTrue();

        (await HasRoleAsync(factory, other.UserKey, role.Id))
            .Should().BeTrue();
    }

    [Fact]
    public async Task RoleStore_ShouldIsolateRolesBetweenTenants()
    {
        using var factory = NewFactory();

        var tenantA = TenantKeys.Single;
        var tenantB = TenantKey.FromExternal("integration-tenant-b");

        using var scope = factory.Services.CreateScope();

        var storeFactory = scope.ServiceProvider
            .GetRequiredService<IRoleStoreFactory>();

        var role = Role.Create(
            id: null,
            tenant: tenantA,
            name: UniqueRoleName(),
            permissions: [],
            now: factory.Clock.UtcNow);

        await storeFactory.Create(tenantA).AddAsync(role, TestContext.Current.CancellationToken);

        var fromA = await storeFactory.Create(tenantA)
            .GetAsync(new RoleKey(tenantA, role.Id), TestContext.Current.CancellationToken);

        var fromB = await storeFactory.Create(tenantB)
            .GetAsync(new RoleKey(tenantB, role.Id), TestContext.Current.CancellationToken);

        fromA.Should().NotBeNull();
        fromB.Should().BeNull();
    }

    [Fact]
    public async Task GetMyPermissions_WhenRolePermissionsChange_ReturnsUpdatedPermissions()
    {
        using var factory = NewFactory();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var oldPermission = Permission.From("reports.read");
        var newPermission = Permission.From("reports.export");

        var role = await SeedRoleAsync(
            factory,
            [oldPermission]);

        await SeedAssignmentAsync(
            factory,
            user.UserKey,
            role.Id);

        using var client = await AuthenticatedClientAsync(factory, user);

        // First request: the user has the original permission.
        using (var response = await CsrfTestClient.PostJsonAsync(client,
            $"{SelfBase}/permissions/get",
            new { }))
        {
            response.StatusCode.Should().Be(HttpStatusCode.OK);

            var result = await response.Content
                .ReadFromJsonAsync<UserPermissionsResult>(cancellationToken: TestContext.Current.CancellationToken);

            result.Should().NotBeNull();

            result!.Permissions.Should().Contain(oldPermission);
            result.Permissions.Should().NotContain(newPermission);
        }

        // Update the persisted role permissions.
        using (var scope = factory.Services.CreateScope())
        {
            var roleStoreFactory = scope.ServiceProvider
                .GetRequiredService<IRoleStoreFactory>();

            var store = roleStoreFactory.Create(TenantKeys.Single);

            var stored = await store.GetAsync(new RoleKey(TenantKeys.Single, role.Id), TestContext.Current.CancellationToken);

            stored.Should().NotBeNull();

            var expectedVersion = stored!.Version;

            stored.SetPermissions(
                [newPermission],
                factory.Clock.UtcNow);

            // Check the entity immediately after mutation.
            stored.Permissions.Should().Contain(newPermission);
            stored.Permissions.Should().NotContain(oldPermission);

            await store.SaveAsync(stored, expectedVersion, TestContext.Current.CancellationToken);

            // Check persistence using a fresh read.
            var saved = await store.GetAsync(
                new RoleKey(TenantKeys.Single, role.Id), TestContext.Current.CancellationToken);

            saved.Should().NotBeNull();
            saved!.Permissions.Should().Contain(newPermission);
            saved.Permissions.Should().NotContain(oldPermission);
        }

        using (var scope = factory.Services.CreateScope())
        {
            var roleStoreFactory = scope.ServiceProvider
                .GetRequiredService<IRoleStoreFactory>();

            var userRoleStoreFactory = scope.ServiceProvider
                .GetRequiredService<IUserRoleStoreFactory>();

            var permissionStore = scope.ServiceProvider
                .GetRequiredService<IUserPermissionStore>();

            var roleStore = roleStoreFactory.Create(TenantKeys.Single);

            var userRoleStore = userRoleStoreFactory.Create(TenantKeys.Single);

            // 1. Was the role updated?
            var updatedRole = await roleStore.GetAsync(
                new RoleKey(TenantKeys.Single, role.Id), TestContext.Current.CancellationToken);

            updatedRole.Should().NotBeNull();

            updatedRole!.Permissions.Should().Contain(newPermission);
            updatedRole.Permissions.Should().NotContain(oldPermission);

            // 2. Does the user still have the role?
            var assignments = await userRoleStore.GetAssignmentsAsync(
                user.UserKey, TestContext.Current.CancellationToken);

            assignments.Should().Contain(x => x.RoleId == role.Id);

            // 3. Can the permission store resolve the updated permission?
            var permissions = await permissionStore.GetPermissionsAsync(
                TenantKeys.Single,
                user.UserKey, TestContext.Current.CancellationToken);

            permissions.Should().Contain(newPermission);
            permissions.Should().NotContain(oldPermission);
        }

        // Second request: the new permission must be visible.
        using (var response = await client.PostAsJsonAsync(
            $"{SelfBase}/permissions/get",
            new { }, cancellationToken: TestContext.Current.CancellationToken))
        {
            response.StatusCode.Should().Be(HttpStatusCode.OK);

            var result = await response.Content
                .ReadFromJsonAsync<UserPermissionsResult>(cancellationToken: TestContext.Current.CancellationToken);

            result.Should().NotBeNull();

            result!.Permissions.Should().Contain(newPermission);
            result.Permissions.Should().NotContain(oldPermission);
        }
    }

    [Fact]
    public async Task GetMyPermissions_Anonymous_ShouldReturnUnauthorized()
    {
        using var factory = NewFactory();

        using var client = CreateClient(factory);

        using var response = await client.PostAsJsonAsync(
            $"{SelfBase}/permissions/get",
            new { }, cancellationToken: TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task GetMyPermissions_WhenNoRoles_ReturnsEmpty()
    {
        using var factory = NewFactory();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = await AuthenticatedClientAsync(factory, user);

        using var response = await CsrfTestClient.PostJsonAsync(client,
            $"{SelfBase}/permissions/get",
            new { });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content
            .ReadFromJsonAsync<UserPermissionsResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.Permissions.Should().BeEmpty();
    }

    [Fact]
    public async Task GetMyPermissions_DoesNotReturnOtherUsersPermissions()
    {
        using var factory = NewFactory();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var other = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var permission = Permission.From("reports.export");

        var role = await SeedRoleAsync(
            factory,
            [permission]);

        await SeedAssignmentAsync(
            factory,
            other.UserKey,
            role.Id);

        using var client = await AuthenticatedClientAsync(factory, user);

        using var response = await CsrfTestClient.PostJsonAsync(client,
            $"{SelfBase}/permissions/get",
            new { });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content
            .ReadFromJsonAsync<UserPermissionsResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();

        result!.Permissions.Should().NotContain(permission);
    }

    // --------------------------------------------------
    // Test infrastructure
    // --------------------------------------------------

    private static AuthServerFactory NewFactory()
    {
        var factory = new AuthServerFactory();
        factory.Clock.Reset();
        return factory;
    }

    private static string UniqueRoleName()
        => $"role-{Guid.NewGuid():N}";

    private static string RoleUrl(RoleId id, string operation)
        => $"{AdminBase}/roles/{id.Value}/{operation}";

    private static string UserRolesUrl(UserKey userKey, string operation)
        => $"{AdminBase}/users/{userKey.Value}/roles/{operation}";

    private static async Task GrantAsync(AuthServerFactory factory, IntegrationTestUser user, params string[] permissions)
    {
        await factory.GrantPermissionsAsync(
            user.UserKey,
            permissions);
    }

    private static HttpClient CreateClient(AuthServerFactory factory)
    {
        var client = factory.CreateClient(
            new WebApplicationFactoryClientOptions
            {
                AllowAutoRedirect = false,
                HandleCookies = false
            });

        client.DefaultRequestHeaders.Add(
            "Origin",
            "https://localhost:6130");

        client.DefaultRequestHeaders.Add(
            "X-UDID",
            $"authorization-test-{Guid.NewGuid():N}");

        return client;
    }

    private static async Task<HttpClient> AuthenticatedClientAsync(AuthServerFactory factory, IntegrationTestUser user)
    {
        var client = CreateClient(factory);

        using var response = await CsrfTestClient.PostJsonAsync(
            client,
            "/auth/login",
            new
            {
                identifier = user.Identifier,
                secret = user.Secret
            });

        var body = await response.Content.ReadAsStringAsync(
            TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(
            HttpStatusCode.Found,
            $"login failed with {(int)response.StatusCode}: {body}");

        response.Headers.TryGetValues("Set-Cookie", out var values)
            .Should().BeTrue();

        var cookie = values!
            .First(x => x.StartsWith(UAuthConstants.Cookies.SessionId, StringComparison.OrdinalIgnoreCase))
            .Split(';', 2)[0];

        client.DefaultRequestHeaders.Add("Cookie", cookie);

        return client;
    }

    private static async Task<Role> SeedRoleAsync(AuthServerFactory factory, IEnumerable<Permission>? permissions = null)
    {
        using var scope = factory.Services.CreateScope();

        var storeFactory = scope.ServiceProvider
            .GetRequiredService<IRoleStoreFactory>();

        var role = Role.Create(
            id: null,
            tenant: TenantKeys.Single,
            name: UniqueRoleName(),
            permissions: permissions,
            now: factory.Clock.UtcNow);

        await storeFactory
            .Create(TenantKeys.Single)
            .AddAsync(role);

        return role;
    }

    private static async Task<Role?> ReadRoleAsync(AuthServerFactory factory, RoleId roleId)
    {
        using var scope = factory.Services.CreateScope();

        var storeFactory = scope.ServiceProvider
            .GetRequiredService<IRoleStoreFactory>();

        return await storeFactory
            .Create(TenantKeys.Single)
            .GetAsync(new RoleKey(TenantKeys.Single, roleId));
    }

    private static async Task<Role?> FindRoleByNameAsync(AuthServerFactory factory, string name)
    {
        using var scope = factory.Services.CreateScope();

        var storeFactory = scope.ServiceProvider
            .GetRequiredService<IRoleStoreFactory>();

        return await storeFactory
            .Create(TenantKeys.Single)
            .GetByNameAsync(name.ToUpperInvariant());
    }

    private static async Task SeedAssignmentAsync(AuthServerFactory factory, UserKey userKey, RoleId roleId)
    {
        using var scope = factory.Services.CreateScope();

        var storeFactory = scope.ServiceProvider
            .GetRequiredService<IUserRoleStoreFactory>();

        await storeFactory
            .Create(TenantKeys.Single)
            .AssignAsync(userKey, roleId, factory.Clock.UtcNow);
    }

    private static async Task<bool> HasRoleAsync(AuthServerFactory factory, UserKey userKey, RoleId roleId)
    {
        using var scope = factory.Services.CreateScope();

        var storeFactory = scope.ServiceProvider
            .GetRequiredService<IUserRoleStoreFactory>();

        var assignments = await storeFactory
            .Create(TenantKeys.Single)
            .GetAssignmentsAsync(userKey);

        return assignments.Any(x => x.RoleId == roleId);
    }
}
