using CodeBeam.UltimateAuth.Authorization.Contracts;
using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using AwesomeAssertions;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class UAuthClientAuthorizationTests : UAuthClientTestBase
{
    [Fact]
    public async Task AssignRole_Should_Call_Correct_Endpoint_And_Publish_Event()
    {
        Request.Setup(x => x.SendJsonAsync(
                It.IsAny<string>(),
                It.IsAny<object>(),
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(Success());

        var client = CreateClient();

        var request = new AssignRoleRequest
        {
            UserKey = UserKey.FromString("user-1"),
            RoleName = "admin"
        };

        await client.Authorization.AssignRoleToUserAsync(request);

        Request.Verify(x => x.SendJsonAsync(
            $"/auth/admin/authorization/users/{request.UserKey.Value}/roles/assign",
            It.Is<AssignRoleRequest>(r => r.UserKey == request.UserKey && r.RoleName == request.RoleName),
            UAuthRequestAuthentication.Recoverable,
            It.IsAny<CancellationToken>()),
            Times.Once);

        Events.Verify(x => x.PublishAsync(
            It.Is<UAuthStateEventArgs>(e => e.Type == UAuthStateEvent.AuthorizationChanged)),
            Times.Once);
    }

    [Fact]
    public async Task RemoveRole_Should_Publish_Event_On_Success()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(Success());

        var client = CreateClient();

        var request = new RemoveRoleRequest
        {
            UserKey = UserKey.FromString("user-1"),
            RoleName = "admin"
        };

        await client.Authorization.RemoveRoleFromUserAsync(request);
        Events.Verify(x => x.PublishAsync(It.Is<UAuthStateEventArgs>(e => e.Type == UAuthStateEvent.AuthorizationChanged)), Times.Once);
    }

    [Fact]
    public async Task AssignRole_Should_NOT_Publish_Event_On_Failure()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(new UAuthTransportResult { Ok = false, Status = 400 });

        var client = CreateClient();

        var request = new AssignRoleRequest
        {
            UserKey = UserKey.FromString("user-1"),
            RoleName = "admin"
        };

        await client.Authorization.AssignRoleToUserAsync(request);

        Events.Verify(x => x.PublishAsync(It.IsAny<UAuthStateEventArgs>()), Times.Never);
    }

    [Fact]
    public async Task Check_Should_Return_Result()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(new AuthorizationResult
            {
                IsAllowed = true
            }));

        var client = CreateClient();
        var result = await client.Authorization.CheckAsync(new AuthorizationCheckRequest() { Action = UAuthActions.Authorization.Roles.CreateAdmin, Resource = "roles" });
        result.IsSuccess.Should().BeTrue();
        result.Value!.IsAllowed.Should().BeTrue();
    }

    [Fact]
    public async Task QueryRoles_Should_Return_Data()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(new PagedResult<RoleInfo>(
                new List<RoleInfo>(),
                0, 1, 10, null, false)));

        var client = CreateClient();
        var result = await client.Authorization.QueryRolesAsync(new RoleQuery());
        result.IsSuccess.Should().BeTrue();
        result.Value.Should().NotBeNull();
    }

    [Fact]
    public async Task GetMyRoles_Should_Call_Correct_Endpoint_And_Return_Data()
    {
        var userKey = UserKey.FromString("user-1");

        var response = new UserRolesGetResult
        {
            UserKey = userKey,
            Roles = new PagedResult<UserRoleInfo>(
                new List<UserRoleInfo>
                {
                new UserRoleInfo
                {
                    Tenant = TenantKeys.Single,
                    UserKey = userKey,
                    RoleId = RoleId.From(Guid.NewGuid()),
                    Name = "admin",
                    AssignedAt = DateTimeOffset.UtcNow
                }
                },
                totalCount: 1,
                pageNumber: 1,
                pageSize: 10,
                sortBy: null,
                descending: false)
        };

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(response));

        var client = CreateClient();
        var result = await client.Authorization.GetMyRolesAsync();
        Request.Verify(x => x.SendJsonAsync("/auth/me/authorization/roles/get", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().NotBeNull();
        result.Value!.UserKey.Should().Be(userKey);
        result.Value.Roles.Items.Should().HaveCount(1);
        result.Value.Roles.Items[0].Name.Should().Be("admin");
    }

    [Fact]
    public async Task GetUserRoles_Should_Call_Admin_Endpoint()
    {
        var userKey = UserKey.FromString("user-1");

        var response = new UserRolesGetResult
        {
            UserKey = userKey,
            Roles = new PagedResult<UserRoleInfo>(
                new List<UserRoleInfo>
                {
                new UserRoleInfo
                {
                    Tenant = TenantKeys.Single,
                    UserKey = userKey,
                    RoleId = RoleId.From(Guid.NewGuid()),
                    Name = "admin",
                    AssignedAt = DateTimeOffset.UtcNow
                }
                },
                totalCount: 1,
                pageNumber: 1,
                pageSize: 10,
                sortBy: null,
                descending: false)
        };

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(response));

        var client = CreateClient();
        var result = await client.Authorization.GetUserRolesAsync(userKey);
        Request.Verify(x => x.SendJsonAsync($"/auth/admin/authorization/users/{userKey.Value}/roles/get", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().NotBeNull();
        result.Value!.UserKey.Should().Be(userKey);
        result.Value.Roles.Items.Should().HaveCount(1);
        result.Value.Roles.Items[0].Name.Should().Be("admin");
    }

    [Fact]
    public async Task CreateRole_Should_Return_Result()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(new RoleInfo() { Name = "admin" }));

        var client = CreateClient();
        var result = await client.Authorization.CreateRoleAsync(new CreateRoleRequest() { Name = "admin" });
        result.IsSuccess.Should().BeTrue();
        result.Value.Should().NotBeNull();
    }

    [Fact]
    public async Task RenameRole_Should_Publish_Event_On_Success()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(new UAuthTransportResult { Ok = true, Status = 200 });

        var client = CreateClient();
        var request = new RenameRoleRequest
        {
            Id = RoleId.From(Guid.NewGuid()),
            Name = "new-role"
        };

        await client.Authorization.RenameRoleAsync(request);
        Events.Verify(x => x.PublishAsync(It.Is<UAuthStateEventArgs>(e => e.Type == UAuthStateEvent.AuthorizationChanged)), Times.Once);
    }

    [Fact]
    public async Task RenameRole_Should_NOT_Publish_Event_On_Failure()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(new UAuthTransportResult { Ok = false, Status = 400 });

        var client = CreateClient();

        await client.Authorization.RenameRoleAsync(new RenameRoleRequest
        {
            Id = RoleId.From(Guid.NewGuid()),
            Name = "fail"
        });

        Events.Verify(x => x.PublishAsync(It.IsAny<UAuthStateEventArgs>()), Times.Never);
    }

    [Fact]
    public async Task SetRolePermissions_Should_Publish_Event_On_Success()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(new UAuthTransportResult { Ok = true, Status = 200 });

        var client = CreateClient();

        var request = new SetRolePermissionsRequest
        {
            RoleId = RoleId.From(Guid.NewGuid()),
            Permissions = new List<Permission> { Permission.From("read"), Permission.From("write") }
        };

        await client.Authorization.SetRolePermissionsAsync(request);
        Events.Verify(x => x.PublishAsync(It.Is<UAuthStateEventArgs>(e => e.Type == UAuthStateEvent.AuthorizationChanged)), Times.Once);
    }

    [Fact]
    public async Task DeleteRole_Should_Publish_Event_On_Success()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(new RoleDeleteResult()));

        var client = CreateClient();

        var request = new DeleteRoleRequest
        {
            Id = RoleId.From(Guid.NewGuid())
        };

        await client.Authorization.DeleteRoleAsync(request);
        Events.Verify(x => x.PublishAsync(It.Is<UAuthStateEventArgs>(e => e.Type == UAuthStateEvent.AuthorizationChanged)), Times.Once);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Check_Should_Return_Structured_Denial(bool requiresReauthentication)
    {
        var expected = requiresReauthentication
            ? AuthorizationResult.ReauthRequired()
            : AuthorizationResult.Deny("access_denied");

        Request.Setup(x => x.SendJsonAsync(
                "/auth/me/authorization/check",
                It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(expected));

        var client = CreateClient();

        var request = new AuthorizationCheckRequest
        {
            Action = "orders.delete",
            Resource = "orders",
            ResourceId = "order-123"
        };

        var result = await client.Authorization.CheckAsync(request);

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().NotBeNull();

        result.Value!.IsAllowed.Should().BeFalse();
        result.Value.RequiresReauthentication
            .Should().Be(requiresReauthentication);

        result.Value.DenyReason
            .Should().Be(expected.DenyReason);

        Request.Verify(x => x.SendJsonAsync(
            "/auth/me/authorization/check",
            It.Is<AuthorizationCheckRequest>(r =>
                r.Action == request.Action &&
                r.Resource == request.Resource &&
                r.ResourceId == request.ResourceId), UAuthRequestAuthentication.Recoverable),
            Times.Once);
    }

    [Fact]
    public async Task GetMyPermissions_Should_Call_Self_Endpoint_And_Return_Data()
    {
        var response = new UserPermissionsResult
        {
            Permissions =
            [
                Permission.From("users.read"),
                Permission.From("reports.*")
            ]
        };

        Request.Setup(x => x.SendJsonAsync(
                "/auth/me/authorization/permissions/get",
                It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(response));

        var client = CreateClient();

        var result = await client.Authorization.GetMyPermissionsAsync();

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().NotBeNull();

        result.Value!.Permissions.Select(x => x.Value)
            .Should().BeEquivalentTo(
                "users.read",
                "reports.*");

        Request.Verify(x => x.SendJsonAsync(
            "/auth/me/authorization/permissions/get",
            It.IsAny<object>(), UAuthRequestAuthentication.Recoverable),
            Times.Once);

        Events.Verify(x => x.PublishAsync(
            It.IsAny<UAuthStateEventArgs>()),
            Times.Never);
    }

    [Fact]
    public async Task GetMyPermissions_WhenRequestFails_ReturnsFailure()
    {
        Request.Setup(x => x.SendJsonAsync("/auth/me/authorization/permissions/get", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = false,
                Status = 401
            });

        var client = CreateClient();

        var result = await client.Authorization.GetMyPermissionsAsync();

        result.IsSuccess.Should().BeFalse();
        result.Value.Should().BeNull();
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(true, false)]
    public async Task RoleLifecycle_Should_Call_Correct_Endpoint_And_Publish_Event_Only_On_Success(bool purge, bool success)
    {
        var roleId = RoleId.New();

        var operation = purge ? "purge" : "restore";

        var endpoint =
            $"/auth/admin/authorization/roles/{roleId.Value}/{operation}";

        Request.Setup(x => x.SendJsonAsync(
                endpoint,
                null,
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(success ? Success() : Failure());

        var client = CreateClient();

        var result = purge
            ? await client.Authorization.PurgeRoleAsync(roleId)
            : await client.Authorization.RestoreRoleAsync(roleId);

        result.IsSuccess.Should().Be(success);

        Request.Verify(x => x.SendJsonAsync(
                endpoint,
                null,
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()),
            Times.Once);

        Request.VerifyNoOtherCalls();

        Events.Verify(x => x.PublishAsync(
                It.Is<UAuthStateEventArgs>(e =>
                    e.Type == UAuthStateEvent.AuthorizationChanged)),
            success ? Times.Once() : Times.Never());

        Events.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RoleLifecycle_When_Transport_Throws_Should_Not_Publish_Event(bool purge)
    {
        var roleId = RoleId.New();

        var operation = purge ? "purge" : "restore";

        var endpoint =
            $"/auth/admin/authorization/roles/{roleId.Value}/{operation}";

        var exception = new HttpRequestException(
            "Connection interrupted.");

        Request.Setup(x => x.SendJsonAsync(
                endpoint,
                null,
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(exception);

        var client = CreateClient();

        Func<Task> act = async () =>
        {
            if (purge)
            {
                await client.Authorization.PurgeRoleAsync(roleId);
            }
            else
            {
                await client.Authorization.RestoreRoleAsync(roleId);
            }
        };

        var thrown = await act.Should()
            .ThrowAsync<HttpRequestException>();

        thrown.Which.Should().BeSameAs(exception);

        Request.Verify(x => x.SendJsonAsync(
                endpoint,
                null,
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()),
            Times.Once);

        Request.VerifyNoOtherCalls();
        Events.VerifyNoOtherCalls();
    }
}
