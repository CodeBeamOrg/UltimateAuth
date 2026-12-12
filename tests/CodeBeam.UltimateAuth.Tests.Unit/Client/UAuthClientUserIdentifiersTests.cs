using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using CodeBeam.UltimateAuth.Users.Contracts;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class UAuthClientUserIdentifiersTests : UAuthClientTestBase
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task GetIdentifiers_Should_Create_Default_Query_When_Null(bool admin)
    {
        var userKey = UserKey.FromString("user-1");

        var endpoint = admin
            ? $"/auth/admin/users/{userKey.Value}/identifiers/get"
            : "/auth/me/identifiers/get";

        var response = new PagedResult<UserIdentifierInfo>(
            [],
            0,
            1,
            10,
            null,
            false);

        Request.Setup(x => x.SendJsonAsync(
                endpoint,
                It.Is<object>(o =>
                    o is UserIdentifierQuery &&
                    ((UserIdentifierQuery)o).DeletionFilter ==
                        SoftDeleteFilter.ExcludeDeleted &&
                    ((UserIdentifierQuery)o).UserKey == null &&
                    ((UserIdentifierQuery)o).PageNumber == 1 &&
                    ((UserIdentifierQuery)o).PageSize == 0),
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(SuccessJson(response));

        var client = CreateIdentifierClient();

        var result = admin
            ? await client.Identifiers.GetUserAsync(userKey)
            : await client.Identifiers.GetMyAsync();

        Assert.True(result.IsSuccess);
        Assert.NotNull(result.Value);
        Assert.Empty(result.Value.Items);

        Request.Verify(x => x.SendJsonAsync(
                endpoint,
                It.IsAny<UserIdentifierQuery>(),
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()),
            Times.Once);

        Request.VerifyNoOtherCalls();
        Events.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task AddMy_Should_Publish_Event_On_Success()
    {
        var request = new AddUserIdentifierRequest() { Value = "uauth" };

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(Success());

        var client = CreateIdentifierClient();
        await client.Identifiers.AddMyAsync(request);

        Events.Verify(x =>
            x.PublishAsync(It.Is<UAuthStateEventArgs<AddUserIdentifierRequest>>(e =>
                e.Type == UAuthStateEvent.IdentifiersChanged &&
                e.Payload == request)),
            Times.Once);
    }

    [Fact]
    public async Task AddMy_Should_NOT_Publish_Event_On_Failure()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(Failure());

        var client = CreateIdentifierClient();
        await client.Identifiers.AddMyAsync(new AddUserIdentifierRequest() { Value = "uauth" });
        Events.Verify(x => x.PublishAsync(It.IsAny<UAuthStateEventArgs>()), Times.Never);
    }

    [Fact]
    public async Task UpdateMy_Should_Publish_Event_On_Success()
    {
        var request = new UpdateUserIdentifierRequest() { NewValue = "uauth" };

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(Success());

        var client = CreateIdentifierClient();
        await client.Identifiers.UpdateMyAsync(request);
        Events.Verify(x => x.PublishAsync(It.Is<UAuthStateEventArgs<UpdateUserIdentifierRequest>>(e => e.Payload == request)), Times.Once);
    }

    [Fact]
    public async Task SetMyPrimary_Should_Publish_Event_On_Success()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(Success());

        var client = CreateIdentifierClient();
        await client.Identifiers.SetMyPrimaryAsync(new SetPrimaryUserIdentifierRequest());
        Events.Verify(x => x.PublishAsync(It.Is<UAuthStateEventArgs>(e => e.Type == UAuthStateEvent.IdentifiersChanged)), Times.Once);
    }

    [Fact]
    public async Task UnsetMyPrimary_Should_Publish_Event_On_Success()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(Success());

        var client = CreateIdentifierClient();
        await client.Identifiers.UnsetMyPrimaryAsync(new UnsetPrimaryUserIdentifierRequest());
        Events.Verify(x => x.PublishAsync(It.Is<UAuthStateEventArgs>(e => e.Type == UAuthStateEvent.IdentifiersChanged)), Times.Once);
    }

    [Fact]
    public async Task VerifyMy_Should_Publish_Event_On_Success()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(Success());

        var client = CreateIdentifierClient();
        await client.Identifiers.VerifyMyAsync(new VerifyUserIdentifierRequest());
        Events.Verify(x => x.PublishAsync(It.Is<UAuthStateEventArgs>(e => e.Type == UAuthStateEvent.IdentifiersChanged)), Times.Once);
    }

    [Fact]
    public async Task DeleteMy_Should_Publish_Event_On_Success()
    {
        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(Success());

        var client = CreateIdentifierClient();
        await client.Identifiers.DeleteMyAsync(new DeleteUserIdentifierRequest());
        Events.Verify(x => x.PublishAsync(It.Is<UAuthStateEventArgs>(e => e.Type == UAuthStateEvent.IdentifiersChanged)), Times.Once);
    }

    [Fact]
    public async Task AddUser_Should_Call_Admin_Endpoint()
    {
        var userKey = UserKey.FromString("user-1");

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(Success());

        var client = CreateIdentifierClient();
        await client.Identifiers.AddUserAsync(userKey, new AddUserIdentifierRequest() { Value = "uauth"});
        Request.Verify(x => x.SendJsonAsync($"/auth/admin/users/{userKey}/identifiers/add", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);
    }

    [Fact]
    public async Task DeleteUser_Should_Call_Admin_Endpoint()
    {
        var userKey = UserKey.FromString("user-1");

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(Success());

        var client = CreateIdentifierClient();
        await client.Identifiers.DeleteUserAsync(userKey, new DeleteUserIdentifierRequest());
        Request.Verify(x => x.SendJsonAsync($"/auth/admin/users/{userKey}/identifiers/delete", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);
    }

    [Fact]
    public async Task UpdateUser_Should_Call_Admin_Endpoint()
    {
        var userKey = UserKey.FromString("user-1");

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(Success());

        var client = CreateIdentifierClient();
        await client.Identifiers.UpdateUserAsync(userKey, new UpdateUserIdentifierRequest() { NewValue = "uauth" });
        Request.Verify(x => x.SendJsonAsync($"/auth/admin/users/{userKey.Value}/identifiers/update", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);
        Events.Verify(x => x.PublishAsync(It.IsAny<UAuthStateEventArgs>()), Times.Never);
    }

    [Fact]
    public async Task SetUserPrimary_Should_Call_Admin_Endpoint()
    {
        var userKey = UserKey.FromString("user-1");

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(Success());

        var client = CreateIdentifierClient();
        await client.Identifiers.SetUserPrimaryAsync(userKey, new SetPrimaryUserIdentifierRequest());
        Request.Verify(x => x.SendJsonAsync($"/auth/admin/users/{userKey.Value}/identifiers/set-primary", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);
    }

    [Fact]
    public async Task UnsetUserPrimary_Should_Call_Admin_Endpoint()
    {
        var userKey = UserKey.FromString("user-1");

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(Success());

        var client = CreateIdentifierClient();
        await client.Identifiers.UnsetUserPrimaryAsync(userKey, new UnsetPrimaryUserIdentifierRequest());
        Request.Verify(x => x.SendJsonAsync($"/auth/admin/users/{userKey.Value}/identifiers/unset-primary", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);
        Events.Verify(x => x.PublishAsync(It.IsAny<UAuthStateEventArgs>()), Times.Never);
    }

    [Fact]
    public async Task VerifyUser_Should_Call_Admin_Endpoint()
    {
        var userKey = UserKey.FromString("user-1");

        Request.Setup(x => x.SendJsonAsync(It.IsAny<string>(), It.IsAny<object>(), UAuthRequestAuthentication.Recoverable))
            .ReturnsAsync(Success());

        var client = CreateIdentifierClient();
        await client.Identifiers.VerifyUserAsync(userKey, new VerifyUserIdentifierRequest());
        Request.Verify(x => x.SendJsonAsync($"/auth/admin/users/{userKey.Value}/identifiers/verify", It.IsAny<object>(), UAuthRequestAuthentication.Recoverable), Times.Once);
        Events.Verify(x => x.PublishAsync(It.IsAny<UAuthStateEventArgs>()), Times.Never);
    }

    [Theory]
    [InlineData(false, SoftDeleteFilter.ExcludeDeleted)]
    [InlineData(false, SoftDeleteFilter.IncludeDeleted)]
    [InlineData(false, SoftDeleteFilter.OnlyDeleted)]
    [InlineData(true, SoftDeleteFilter.ExcludeDeleted)]
    [InlineData(true, SoftDeleteFilter.IncludeDeleted)]
    [InlineData(true, SoftDeleteFilter.OnlyDeleted)]
    public async Task GetIdentifiers_Should_Use_Given_Query(
    bool admin,
    SoftDeleteFilter deletionFilter)
    {
        var userKey = UserKey.FromString("user-1");

        var endpoint = admin
            ? $"/auth/admin/users/{userKey.Value}/identifiers/get"
            : "/auth/me/identifiers/get";

        var query = new UserIdentifierQuery
        {
            DeletionFilter = deletionFilter,
            PageNumber = 2,
            PageSize = 15,
            SortBy = "CreatedAt",
            Descending = true
        };

        var response = new PagedResult<UserIdentifierInfo>(
            [],
            15,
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

        var client = CreateIdentifierClient();

        var result = admin
            ? await client.Identifiers.GetUserAsync(userKey, query)
            : await client.Identifiers.GetMyAsync(query);

        Assert.True(result.IsSuccess);
        Assert.NotNull(result.Value);
        Assert.Equal(2, result.Value.PageNumber);
        Assert.Equal(15, result.Value.PageSize);
        Assert.Equal(15, result.Value.TotalCount);

        Request.Verify(x => x.SendJsonAsync(
                endpoint,
                It.Is<object>(o => ReferenceEquals(o, query)),
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()),
            Times.Once);

        Request.VerifyNoOtherCalls();
        Events.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RestoreMy_Should_Publish_Event_Only_On_Success(
    bool success)
    {
        var request = new RestoreUserIdentifierRequest
        {
            Id = Guid.NewGuid()
        };

        const string endpoint = "/auth/me/identifiers/restore";

        Request.Setup(x => x.SendJsonAsync(
                endpoint,
                It.Is<object>(o => ReferenceEquals(o, request)),
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(success ? Success() : Failure());

        var client = CreateIdentifierClient();

        var result = await client.Identifiers.RestoreMyAsync(request);

        Assert.Equal(success, result.IsSuccess);

        Request.Verify(x => x.SendJsonAsync(
                endpoint,
                It.Is<object>(o => ReferenceEquals(o, request)),
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()),
            Times.Once);

        Request.VerifyNoOtherCalls();

        Events.Verify(x => x.PublishAsync(
                It.Is<UAuthStateEventArgs>(e =>
                    e.Type == UAuthStateEvent.IdentifiersChanged)),
            success ? Times.Once() : Times.Never());

        Events.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(true, false)]
    public async Task AdminIdentifierLifecycle_Should_Forward_Request_Without_Publishing_Event(
    bool purge,
    bool success)
    {
        var userKey = UserKey.FromString("user-1");
        var identifierId = Guid.NewGuid();

        var operation = purge ? "purge" : "restore";

        var endpoint =
            $"/auth/admin/users/{userKey.Value}/identifiers/{operation}";

        var restoreRequest = new RestoreUserIdentifierRequest
        {
            Id = identifierId
        };

        var purgeRequest = new PurgeUserIdentifierRequest
        {
            Id = identifierId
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

        var client = CreateIdentifierClient();

        var result = purge
            ? await client.Identifiers.PurgeUserAsync(
                userKey, purgeRequest)
            : await client.Identifiers.RestoreUserAsync(
                userKey, restoreRequest);

        Assert.Equal(success, result.IsSuccess);

        Request.Verify(x => x.SendJsonAsync(
                endpoint,
                It.Is<object>(o => ReferenceEquals(o, request)),
                UAuthRequestAuthentication.Recoverable,
                It.IsAny<CancellationToken>()),
            Times.Once);

        Request.VerifyNoOtherCalls();
        Events.VerifyNoOtherCalls();
    }
}
