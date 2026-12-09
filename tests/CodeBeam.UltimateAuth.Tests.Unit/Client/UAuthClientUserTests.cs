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

    [Theory]
    [InlineData(false, true)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(true, false)]
    public async Task AccountLifecycle_Should_Call_Admin_Endpoint_Without_Publishing_Event(bool purge, bool success)
    {
        var userKey = UserKey.FromString("user-1");

        var operation = purge ? "purge" : "restore";

        var endpoint =
            $"/auth/admin/users/{userKey.Value}/{operation}";

        Request.Setup(x => x.SendJsonAsync(
                endpoint,
                null,
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(success ? Success() : Failure());

        var client = CreateUserClient();

        var result = purge
            ? await client.Users.PurgeUserAsync(userKey)
            : await client.Users.RestoreUserAsync(userKey);

        result.IsSuccess.Should().Be(success);

        Request.Verify(x => x.SendJsonAsync(
                endpoint,
                null,
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()),
            Times.Once);

        Request.VerifyNoOtherCalls();

        Events.Verify(x => x.PublishAsync(
            It.IsAny<UAuthStateEventArgs>()),
            Times.Never);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task GetProfiles_Should_Create_Default_Query_When_Null(bool admin)
    {
        var userKey = UserKey.FromString("user-1");

        var endpoint = admin
            ? $"/auth/admin/users/{userKey.Value}/profile/list"
            : "/auth/me/profile/list";

        var response = new PagedResult<UserProfileInfo>(
            [],
            0,
            1,
            20,
            null,
            false);

        Request.Setup(x => x.SendJsonAsync(
                endpoint,
                It.Is<object>(o =>
                    o is UserProfileQuery &&
                    ((UserProfileQuery)o).DeletionFilter ==
                        SoftDeleteFilter.ExcludeDeleted &&
                    ((UserProfileQuery)o).ProfileKey == null &&
                    ((UserProfileQuery)o).UserKey == null &&
                    ((UserProfileQuery)o).PageNumber == 1 &&
                    ((UserProfileQuery)o).PageSize == 0),
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(SuccessJson(response));

        var client = CreateUserClient();

        var result = admin
            ? await client.Users.GetUserProfilesAsync(userKey)
            : await client.Users.GetMyProfilesAsync();

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().BeEquivalentTo(response);

        Request.Verify(x => x.SendJsonAsync(
                endpoint,
                It.IsAny<UserProfileQuery>(),
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()),
            Times.Once);

        Request.VerifyNoOtherCalls();

        Events.Verify(x => x.PublishAsync(
            It.IsAny<UAuthStateEventArgs>()),
            Times.Never);
    }

    [Theory]
    [InlineData(false, SoftDeleteFilter.ExcludeDeleted)]
    [InlineData(false, SoftDeleteFilter.IncludeDeleted)]
    [InlineData(false, SoftDeleteFilter.OnlyDeleted)]
    [InlineData(true, SoftDeleteFilter.ExcludeDeleted)]
    [InlineData(true, SoftDeleteFilter.IncludeDeleted)]
    [InlineData(true, SoftDeleteFilter.OnlyDeleted)]
    public async Task GetProfiles_Should_Use_Given_Query(
    bool admin,
    SoftDeleteFilter deletionFilter)
    {
        var userKey = UserKey.FromString("user-1");

        var endpoint = admin
            ? $"/auth/admin/users/{userKey.Value}/profile/list"
            : "/auth/me/profile/list";

        var query = new UserProfileQuery
        {
            ProfileKey = ProfileKey.Default,
            DeletionFilter = deletionFilter,
            PageNumber = 2,
            PageSize = 15,
            SortBy = "CreatedAt",
            Descending = true
        };

        var response = new PagedResult<UserProfileInfo>(
            [],
            30,
            2,
            15,
            "CreatedAt",
            true);

        Request.Setup(x => x.SendJsonAsync(
                endpoint,
                It.Is<object>(o => ReferenceEquals(o, query)),
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(SuccessJson(response));

        var client = CreateUserClient();

        var result = admin
            ? await client.Users.GetUserProfilesAsync(
                userKey, query)
            : await client.Users.GetMyProfilesAsync(query);

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().BeEquivalentTo(response);

        Request.Verify(x => x.SendJsonAsync(
                endpoint,
                It.Is<object>(o => ReferenceEquals(o, query)),
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()),
            Times.Once);

        Request.VerifyNoOtherCalls();

        Events.Verify(x => x.PublishAsync(
            It.IsAny<UAuthStateEventArgs>()),
            Times.Never);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RestoreMyProfile_Should_Publish_Event_Only_On_Success(bool success)
    {
        var request = new RestoreProfileRequest
        {
            ProfileKey = ProfileKey.Default
        };

        const string endpoint = "/auth/me/profile/restore";

        Request.Setup(x => x.SendJsonAsync(
                endpoint,
                It.Is<object>(o => ReferenceEquals(o, request)),
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(success ? Success() : Failure());

        var client = CreateUserClient();

        var result = await client.Users
            .RestoreMyProfileAsync(request);

        result.IsSuccess.Should().Be(success);

        Request.Verify(x => x.SendJsonAsync(
                endpoint,
                It.Is<object>(o => ReferenceEquals(o, request)),
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()),
            Times.Once);

        Request.VerifyNoOtherCalls();

        Events.Verify(x => x.PublishAsync(
                It.Is<UAuthStateEventArgsEmpty>(e =>
                    e.Type == UAuthStateEvent.ProfileChanged)),
            success ? Times.Once() : Times.Never());

        Events.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(true, false)]
    public async Task AdminProfileLifecycle_Should_Forward_Request_Without_Publishing_Event(bool purge, bool success)
    {
        var userKey = UserKey.FromString("user-1");

        var operation = purge ? "purge" : "restore";

        var endpoint =
            $"/auth/admin/users/{userKey.Value}/profile/{operation}";

        var restoreRequest = new RestoreProfileRequest
        {
            ProfileKey = ProfileKey.Default
        };

        var purgeRequest = new PurgeProfileRequest
        {
            ProfileKey = ProfileKey.Default
        };

        object request = purge
            ? (object)purgeRequest
            : restoreRequest;

        Request.Setup(x => x.SendJsonAsync(
                endpoint,
                It.Is<object>(o => ReferenceEquals(o, request)),
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(success ? Success() : Failure());

        var client = CreateUserClient();

        var result = purge
            ? await client.Users.PurgeUserProfileAsync(
                userKey, purgeRequest)
            : await client.Users.RestoreUserProfileAsync(
                userKey, restoreRequest);

        result.IsSuccess.Should().Be(success);

        Request.Verify(x => x.SendJsonAsync(
                endpoint,
                It.Is<object>(o => ReferenceEquals(o, request)),
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()),
            Times.Once);

        Request.VerifyNoOtherCalls();

        Events.Verify(x => x.PublishAsync(
            It.IsAny<UAuthStateEventArgs>()),
            Times.Never);
    }
}
