using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using AwesomeAssertions;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class UAuthClientCredentialTests : UAuthClientTestBase
{
    [Fact]
    public async Task AddMy_Should_Call_Correct_Endpoint()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(new CredentialAddResult()));

        var client = CreateCredentialClient();
        await client.Credentials.AddMyAsync(new AddCredentialRequest() { Secret = "uauth" });
        Request.Verify(x => x.SendJsonAsync("/auth/me/credentials/add", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);
    }

    [Fact]
    public async Task ChangeMy_Should_Publish_Event_On_Success()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(new CredentialChangeResult()));

        var client = CreateCredentialClient();
        await client.Credentials.ChangeMyAsync(new ChangeCredentialRequest() { NewSecret = "uauth" });
        Events.Verify(x => x.PublishAsync(It.Is<UAuthStateEventArgsEmpty>(e => e.Type == UAuthStateEvent.CredentialsChangedSelf)), Times.Once);
    }

    [Fact]
    public async Task ChangeMy_Should_NOT_Publish_Event_On_Failure()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(new UAuthTransportResult { Ok = false, Status = 400 });

        var client = CreateCredentialClient();
        await client.Credentials.ChangeMyAsync(new ChangeCredentialRequest() { NewSecret = "uauth" });
        Events.Verify(x => x.PublishAsync(It.IsAny<UAuthStateEventArgs>()), Times.Never);
    }

    [Fact]
    public async Task RevokeMy_Should_Publish_Event()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(new UAuthTransportResult { Ok = true, Status = 200 });

        var client = CreateCredentialClient();
        await client.Credentials.RevokeMyAsync(new RevokeCredentialRequest());
        Events.Verify(x => x.PublishAsync(It.IsAny<UAuthStateEventArgsEmpty>()), Times.Once);
    }

    [Fact]
    public async Task AddUser_Should_Call_Admin_Endpoint()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(new CredentialAddResult()));

        var client = CreateCredentialClient();
        var userKey = UserKey.FromString("user-1");
        await client.Credentials.AddUserAsync(userKey, new AddCredentialRequest() { Secret = "uauth" });
        Request.Verify(x => x.SendJsonAsync($"/auth/admin/users/{userKey.Value}/credentials/add", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);
    }


    [Fact]
    public async Task DeleteUser_Should_Call_Delete_Endpoint()
    {
        var userKey = UserKey.FromString("user-1");

        var request = new DeleteCredentialRequest
        {
            Id = Guid.NewGuid()
        };

        Request
            .Setup(x => x.SendJsonAsync(
                $"/auth/admin/users/{userKey.Value}/credentials/delete",
                It.IsAny<DeleteCredentialRequest>(), UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204
            });

        var client = CreateCredentialClient();

        var result = await client.Credentials.DeleteUserAsync(
            userKey,
            request);

        result.IsSuccess.Should().BeTrue();

        Request.Verify(x => x.SendJsonAsync(
            $"/auth/admin/users/{userKey.Value}/credentials/delete",
            It.Is<DeleteCredentialRequest>(r => r.Id == request.Id),
            UAuthRequestAuthentication.Recoverable,
            It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task BeginResetMy_Should_Call_Correct_Endpoint()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>()))
            .ReturnsAsync(SuccessJson(new CredentialBeginResetResult()));

        var client = CreateCredentialClient();
        await client.Credentials.BeginResetAsync(new BeginResetCredentialRequest() { Identifier = "user1" });
        Request.Verify(x => x.SendJsonAsync("/auth/me/credentials/reset/begin", It.IsAny<object>()), Times.Once);
    }

    [Fact]
    public async Task CompleteResetMy_Should_Publish_Event_On_Success()
    {
        Request.Setup(x => x.SendJsonAsync(
                It.IsAny<string>(),
                It.IsAny<object>()))
            .ReturnsAsync(SuccessJson(CredentialActionResult.Success()));

        var client = CreateCredentialClient();

        var result = await client.Credentials.CompleteResetAsync(
            new CompleteResetCredentialRequest
            {
                NewSecret = "uauth",
                Identifier = "user1",
                ResetToken = "fake_token"
            });

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().NotBeNull();
        result.Value!.IsSuccess.Should().BeTrue();

        Events.Verify(
            x => x.PublishAsync(
                It.Is<UAuthStateEventArgs>(
                    e => e.Type == UAuthStateEvent.CredentialsChanged)),
            Times.Once);
    }

    [Fact]
    public async Task CompleteResetMy_Should_NOT_Publish_Event_When_Typed_Result_Fails()
    {
        Request.Setup(x => x.SendJsonAsync(
                It.IsAny<string>(),
                It.IsAny<object>()))
            .ReturnsAsync(SuccessJson(
                CredentialActionResult.Fail("invalid_reset_proof")));

        var client = CreateCredentialClient();

        var result = await client.Credentials.CompleteResetAsync(
            new CompleteResetCredentialRequest
            {
                NewSecret = "uauth",
                Identifier = "user1",
                ResetToken = "fake_token"
            });

        result.IsSuccess.Should().BeTrue();
        result.Value.Should().NotBeNull();
        result.Value!.IsSuccess.Should().BeFalse();
        result.Value.Error.Should().Be("invalid_reset_proof");

        Events.Verify(
            x => x.PublishAsync(It.IsAny<UAuthStateEventArgs>()),
            Times.Never);
    }

    [Fact]
    public async Task CompleteResetMy_Should_NOT_Publish_Event_On_Failure()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>()))
            .ReturnsAsync(new UAuthTransportResult { Ok = false, Status = 400 });

        var client = CreateCredentialClient();
        await client.Credentials.CompleteResetAsync(new CompleteResetCredentialRequest() { NewSecret = "uauth", Identifier = "user1", ResetToken = "fake_token" });
        Events.Verify(x => x.PublishAsync(It.IsAny<UAuthStateEventArgs>()), Times.Never);
    }

    [Fact]
    public async Task BeginResetUser_Should_Call_Admin_Endpoint()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(new CredentialBeginResetResult()));

        var client = CreateCredentialClient();
        var userKey = UserKey.FromString("user-1");

        await client.Credentials.BeginResetUserAsync(userKey, new BeginResetCredentialRequest() { Identifier = "user1" });

        Request.Verify(x => x.SendJsonAsync($"/auth/admin/users/{userKey.Value}/credentials/reset/begin", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);
    }

    [Fact]
    public async Task CompleteResetUser_Should_NOT_Publish_Event()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(new CredentialActionResult()));

        var client = CreateCredentialClient();
        var userKey = UserKey.FromString("user-1");
        await client.Credentials.CompleteResetUserAsync(userKey, new CompleteResetCredentialRequest() { NewSecret = "uauth", Identifier = "user1", ResetToken = "fake_token" });
        Events.Verify(x => x.PublishAsync(It.IsAny<UAuthStateEventArgs>()), Times.Never);
    }

    [Fact]
    public async Task ChangeUser_Should_Call_Admin_Endpoint()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(SuccessJson(new CredentialChangeResult()));

        var client = CreateCredentialClient();
        var userKey = UserKey.FromString("user-1");

        await client.Credentials.ChangeUserAsync(userKey, new ChangeCredentialRequest() { NewSecret = "uauth" });

        Request.Verify(x => x.SendJsonAsync($"/auth/admin/users/{userKey.Value}/credentials/change", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);
    }

    [Fact]
    public async Task RevokeUser_Should_Call_Admin_Endpoint()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(new UAuthTransportResult { Ok = true, Status = 200 });

        var client = CreateCredentialClient();
        var userKey = UserKey.FromString("user-1");
        await client.Credentials.RevokeUserAsync(userKey, new RevokeCredentialRequest());
        Request.Verify(x => x.SendJsonAsync($"/auth/admin/users/{userKey.Value}/credentials/revoke", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);
    }
}
