using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Errors;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using CodeBeam.UltimateAuth.Users.Contracts;
using AwesomeAssertions;
using Moq;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class UAuthClientUserTests : UAuthClientTestBase
{
    [Fact]
    public async Task GetMe_Should_Call_Correct_Endpoint()
    {
        var response = new UserView
        {
            UserKey = UserKey.FromString("user-1")
        };

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(response));

        var client = CreateUserClient();
        await client.Users.GetMeAsync();

        Request.Verify(x => x.SendJsonAsync(
            "/auth/me/profile/get",
            It.Is<object>(o => o is GetProfileRequest && ((GetProfileRequest)o).ProfileKey == null), UAuthRequestAuthentication.Recoverable), Times.Once);
    }

    [Fact]
    public async Task UpdateMe_Should_Publish_Event_On_Success()
    {
        var request = new UpdateProfileRequest();

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(Success());

        var client = CreateUserClient();
        await client.Users.UpdateMyProfileAsync(request);
        Events.Verify(x =>
            x.PublishAsync(It.Is<UAuthStateEventArgs<UpdateProfileRequest>>(e =>
                e.Type == UAuthStateEvent.ProfileChanged &&
                e.Payload == request)),
            Times.Once);
    }

    [Fact]
    public async Task UpdateMe_Should_NOT_Publish_Event_On_Failure()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(new UAuthTransportResult { Ok = false, Status = 400 });

        var client = CreateUserClient();
        await client.Users.UpdateMyProfileAsync(new UpdateProfileRequest());
        Events.Verify(x => x.PublishAsync(It.IsAny<UAuthStateEventArgs>()), Times.Never);
    }

    [Fact]
    public async Task DeleteMe_Should_Publish_Event_On_Success()
    {
        Request.Setup(x => x.SendJsonAsync(
                "/auth/me/delete",
                null,
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(Success());

        var client = CreateUserClient();

        var result = await client.Users.DeleteMeAsync();

        result.IsSuccess.Should().BeTrue();

        Events.Verify(x => x.PublishAsync(
            It.Is<UAuthStateEventArgs>(e =>
                e.Type == UAuthStateEvent.UserDeleted)),
            Times.Once);

        Request.Verify(x => x.SendJsonAsync(
                "/auth/me/delete",
                null,
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task Query_Should_Call_Admin_Endpoint()
    {
        var response = new PagedResult<UserSummary>(
            new List<UserSummary>(),
            0, 1, 10, null, false);

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(response));

        var client = CreateUserClient();
        await client.Users.QueryAsync(new UserQuery());
        Request.Verify(x => x.SendJsonAsync("/auth/admin/users/query", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);
    }

    [Fact]
    public async Task Create_Should_Call_Public_Endpoint()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(new UserCreateResult() { IsSuccess = true }));

        var client = CreateUserClient();
        await client.Users.CreateAsync(new CreateUserRequest());
        Request.Verify(x => x.SendJsonAsync("/auth/users/create", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);
    }

    [Fact]
    public async Task CreateAsAdmin_Should_Call_Admin_Endpoint()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(new UserCreateResult() { IsSuccess = true}));

        var client = CreateUserClient();
        await client.Users.CreateAsAdminAsync(new CreateUserRequest());
        Request.Verify(x => x.SendJsonAsync("/auth/admin/users/create", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);
    }

    [Fact]
    public async Task ChangeMyStatus_Should_Publish_Event_On_Success()
    {
        var request = new ChangeUserStatusSelfRequest() { NewStatus = SelfAssignableUserStatus.Active };

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(new UserStatusChangeResult() { IsSuccess = true }));

        var client = CreateUserClient();
        await client.Users.ChangeMyStatusAsync(request);
        Events.Verify(x =>
            x.PublishAsync(It.Is<UAuthStateEventArgs<ChangeUserStatusSelfRequest>>(e =>
                e.Type == UAuthStateEvent.ProfileChanged &&
                e.Payload == request)),
            Times.Once);
    }

    [Fact]
    public async Task ChangeUserStatus_Should_Call_Admin_Endpoint()
    {
        var userKey = UserKey.FromString("user-1");

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(new UserStatusChangeResult() { IsSuccess = true }));

        var client = CreateUserClient();
        await client.Users.ChangeUserStatusAsync(userKey, new ChangeUserStatusAdminRequest() { NewStatus = AdminAssignableUserStatus.Active });
        Request.Verify(x => x.SendJsonAsync($"/auth/admin/users/{userKey.Value}/status", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);
    }

    [Fact]
    public async Task DeleteUser_Should_Call_Admin_Endpoint()
    {
        var userKey = UserKey.FromString("user-1");
        var endpoint = $"/auth/admin/users/{userKey.Value}/delete";

        Request.Setup(x => x.SendJsonAsync(
                endpoint,
                null,
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(SuccessJson(new UserDeleteResult
            {
                IsSuccess = true
            }));

        var client = CreateUserClient();

        var result = await client.Users.DeleteUserAsync(userKey);

        result.IsSuccess.Should().BeTrue();

        Request.Verify(x => x.SendJsonAsync(
                endpoint,
                null,
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task GetUser_Should_Call_Admin_Endpoint()
    {
        var userKey = UserKey.FromString("user-1");

        var response = new UserView
        {
            UserKey = userKey
        };

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(response));

        var client = CreateUserClient();
        await client.Users.GetUserAsync(userKey);

        Request.Verify(x => x.SendJsonAsync(
            $"/auth/admin/users/{userKey.Value}/profile/get",
            It.Is<object>(o => o is GetProfileRequest && ((GetProfileRequest)o).ProfileKey == null), UAuthRequestAuthentication.Recoverable), Times.Once);
    }

    [Fact]
    public async Task UpdateUser_Should_Call_Admin_Endpoint()
    {
        var userKey = UserKey.FromString("user-1");

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(Success());

        var client = CreateUserClient();
        await client.Users.UpdateUserProfileAsync(userKey, new UpdateProfileRequest());
        Request.Verify(x => x.SendJsonAsync($"/auth/admin/users/{userKey.Value}/profile/update", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);
    }

    [Fact]
    public async Task Query_Should_Create_Default_Query_When_Null()
    {
        var response = new PagedResult<UserSummary>(
            new List<UserSummary>(),
            0, 1, 10, null, false);

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(response));

        var client = CreateUserClient();
        await client.Users.QueryAsync(null!);
        Request.Verify(x => x.SendJsonAsync("/auth/admin/users/query", It.Is<object>(o => o is UserQuery), UAuthRequestAuthentication.Recoverable), Times.Once);
    }

    [Fact]
    public async Task Query_Should_Use_Given_Query()
    {
        var query = new UserQuery();

        var response = new PagedResult<UserSummary>(
            new List<UserSummary>(),
            0, 1, 10, null, false);

        Request.Setup(x =>
                x.SendJsonAsync(
                    It.IsAny<string>(),
                    It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(response));

        var client = CreateUserClient();

        var result = await client.Users.QueryAsync(query);

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().NotBeNull();

        Request.Verify(x =>
            x.SendJsonAsync(
                "/auth/admin/users/query",
                It.Is<object>(o => ReferenceEquals(o, query)), UAuthRequestAuthentication.Recoverable),
            Times.Once);
    }

    [Fact]
    public async Task ChangeMyStatus_Should_Not_Publish_Event_When_Body_Missing()
    {
        var request = new ChangeUserStatusSelfRequest
        {
            NewStatus = SelfAssignableUserStatus.Active
        };

        Request.Setup(x =>
                x.SendJsonAsync(
                    It.IsAny<string>(),
                    It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 200,
                Body = null
            });

        var client = CreateUserClient();

        Func<Task> act = () => client.Users.ChangeMyStatusAsync(request);

        await act.Should().ThrowAsync<UAuthProtocolException>();

        Events.Verify(x => x.PublishAsync(It.IsAny<UAuthStateEventArgs>()), Times.Never);
    }

    [Fact]
    public async Task TryLogin_TryOnly_Should_Throw_On_Server_Error()
    {
        Request.Setup(x => x.SendJsonAsync(
                It.IsAny<string>(),
                It.IsAny<object>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = false,
                Status = 500,
                Body = JsonSerializer.SerializeToElement(
                    new TryLoginResult { IsSuccess = true })
            });

        var client = CreateFlowClient();

        Func<Task> act = () => client.TryLoginAsync(
            new LoginRequest
            {
                // Fill required fields according to the contract.
            },
            UAuthSubmitMode.TryOnly);

        await act.Should().ThrowAsync<UAuthTransportException>();
    }

    [Fact]
    public async Task Refresh_Should_Throw_On_Server_Error()
    {
        Request.Setup(x => x.SendFormAsync(
                It.IsAny<string>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = false,
                Status = 503
            });

        var client = CreateFlowClient();

        Func<Task> act = () => client.RefreshAsync();

        await act.Should().ThrowAsync<UAuthTransportException>();
    }

    [Fact]
    public async Task Refresh_Should_Throw_On_Network_Error()
    {
        Request.Setup(x => x.SendFormAsync(
                It.IsAny<string>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = false,
                Status = 0
            });

        var client = CreateFlowClient();

        Func<Task> act = () => client.RefreshAsync();

        await act.Should().ThrowAsync<UAuthTransportException>();
    }

    [Fact]
    public async Task GetAuthenticationLockout_CallsAdminEndpoint()
    {
        var userKey = UserKey.FromString("user-1");
        var request = new LockoutQueryRequest(
            AuthenticationSecurityScope.Factor,
            CredentialType.Password);

        var response = new AuthenticationLockoutInfo(
            AuthenticationSecurityScope.Factor,
            CredentialType.Password,
            true, 3, null, null, false, 5);

        Request.Setup(x => x.SendJsonAsync(
                It.IsAny<string>(),
                It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(response));

        var client = CreateUserClient();

        var result = await client.Users
            .GetAuthenticationLockoutAsync(userKey, request);

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().BeEquivalentTo(response);

        Request.Verify(x => x.SendJsonAsync(
            $"/auth/admin/users/{userKey.Value}/authentication/lockout/get",
            It.Is<object>(x => ReferenceEquals(x, request)), UAuthRequestAuthentication.Recoverable),
            Times.Once);
    }

    [Fact]
    public async Task UnlockAuthentication_CallsAdminEndpoint()
    {
        var userKey = UserKey.FromString("user-1");
        var request = new UnlockAuthenticationRequest(
            AuthenticationSecurityScope.Factor,
            CredentialType.Password);

        var state = new AuthenticationLockoutInfo(
            AuthenticationSecurityScope.Factor,
            CredentialType.Password,
            false, 0, null, null, false, 6);

        var response = new AuthenticationUnlockResult(
            AuthenticationSecurityScope.Factor,
            CredentialType.Password,
            state);

        Request.Setup(x => x.SendJsonAsync(
                It.IsAny<string>(),
                It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(response));

        var client = CreateUserClient();

        var result = await client.Users
            .UnlockAuthenticationAsync(userKey, request);

        result.IsSuccess.Should().BeTrue();
        result.Value!.State.IsLocked.Should().BeFalse();

        Request.Verify(x => x.SendJsonAsync(
            $"/auth/admin/users/{userKey.Value}/authentication/unlock",
            It.Is<object>(x => ReferenceEquals(x, request)), UAuthRequestAuthentication.Recoverable),
            Times.Once);

        Events.Verify(x =>
            x.PublishAsync(It.IsAny<UAuthStateEventArgs>()),
            Times.Never);
    }
}
