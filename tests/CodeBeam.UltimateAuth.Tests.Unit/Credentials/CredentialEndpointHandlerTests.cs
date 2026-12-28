using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.Credentials.Reference;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Moq;
using System.Text;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public sealed class CredentialEndpointHandlerTests
{
    // =========================================================
    // GetAll - Self
    // =========================================================

    [Fact]
    public async Task GetAllAsync_WhenUnauthenticated_ReturnsUnauthorized()
    {
        var f = new Fixture(isAuthenticated: false);

        var result = await f.Sut.GetAllAsync(f.HttpContext);

        result.Should().BeOfType<UnauthorizedHttpResult>();

        f.AccessContextFactory.VerifyNoOtherCalls();
        f.Credentials.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetAllAsync_WhenAuthenticated_UsesListSelfAndReturnsOk()
    {
        var f = new Fixture();
        var access = f.SelfAccess(UAuthActions.Credentials.ListSelf);

        f.SetupAccess(
            UAuthActions.Credentials.ListSelf,
            f.UserKey.Value,
            access);

        var serviceResult = new CredentialsGetResult();

        f.Credentials
            .Setup(x => x.GetAllAsync(
                access,
                f.HttpContext.RequestAborted))
            .ReturnsAsync(serviceResult);

        var result = await f.Sut.GetAllAsync(f.HttpContext);

        var ok = result.Should()
            .BeOfType<Ok<CredentialsGetResult>>()
            .Subject;

        ok.Value.Should().BeSameAs(serviceResult);
    }

    // =========================================================
    // Add - Self
    // =========================================================

    [Fact]
    public async Task AddAsync_WhenUnauthenticated_ReturnsUnauthorized()
    {
        var f = new Fixture(isAuthenticated: false);

        f.SetJsonBody(new AddCredentialRequest
        {
            Secret = "new-password"
        });

        var result = await f.Sut.AddAsync(f.HttpContext);

        result.Should().BeOfType<UnauthorizedHttpResult>();

        f.AccessContextFactory.VerifyNoOtherCalls();
        f.Credentials.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task AddAsync_WhenAuthenticated_ForwardsRequestUsingAddSelf()
    {
        var f = new Fixture();
        var access = f.SelfAccess(UAuthActions.Credentials.AddSelf);

        f.SetJsonBody(new AddCredentialRequest
        {
            Secret = "new-password",
        });

        f.SetupAccess(
            UAuthActions.Credentials.AddSelf,
            f.UserKey.Value,
            access);

        var serviceResult = CredentialAddResult.Success(
            Guid.NewGuid(),
            CredentialType.Password);

        f.Credentials
            .Setup(x => x.AddAsync(
                access,
                It.Is<AddCredentialRequest>(r =>
                    r.Secret == "new-password"),
                f.HttpContext.RequestAborted))
            .ReturnsAsync(serviceResult);

        var result = await f.Sut.AddAsync(f.HttpContext);

        var ok = result.Should()
            .BeOfType<Ok<CredentialAddResult>>()
            .Subject;

        ok.Value.Should().BeSameAs(serviceResult);
    }

    // =========================================================
    // Change Secret - Self
    // =========================================================

    [Fact]
    public async Task ChangeSecretAsync_WhenUnauthenticated_ReturnsUnauthorized()
    {
        var f = new Fixture(isAuthenticated: false);

        f.SetJsonBody(new ChangeCredentialRequest
        {
            CurrentSecret = "old",
            NewSecret = "new"
        });

        var result = await f.Sut.ChangeSecretAsync(f.HttpContext);

        result.Should().BeOfType<UnauthorizedHttpResult>();

        f.AccessContextFactory.VerifyNoOtherCalls();
        f.Credentials.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ChangeSecretAsync_WhenAuthenticated_ForwardsRequestUsingChangeSelf()
    {
        var f = new Fixture();
        var access = f.SelfAccess(UAuthActions.Credentials.ChangeSelf);

        f.SetJsonBody(new ChangeCredentialRequest
        {
            CurrentSecret = "old-password",
            NewSecret = "new-password"
        });

        f.SetupAccess(
            UAuthActions.Credentials.ChangeSelf,
            f.UserKey.Value,
            access);

        var serviceResult =
            CredentialChangeResult.Success(CredentialType.Password);

        f.Credentials
            .Setup(x => x.ChangeSecretAsync(
                access,
                It.Is<ChangeCredentialRequest>(r =>
                    r.CurrentSecret == "old-password" &&
                    r.NewSecret == "new-password"),
                f.HttpContext.RequestAborted))
            .ReturnsAsync(serviceResult);

        var result = await f.Sut.ChangeSecretAsync(f.HttpContext);

        var ok = result.Should()
            .BeOfType<Ok<CredentialChangeResult>>()
            .Subject;

        ok.Value.Should().BeSameAs(serviceResult);
    }

    // =========================================================
    // Revoke - Self
    // =========================================================

    [Fact]
    public async Task RevokeAsync_WhenAuthenticated_UsesRevokeSelfAndReturnsNoContent()
    {
        var f = new Fixture();
        var access = f.SelfAccess(UAuthActions.Credentials.RevokeSelf);
        var credentialId = Guid.NewGuid();

        f.SetJsonBody(new RevokeCredentialRequest
        {
            Id = credentialId
        });

        f.SetupAccess(
            UAuthActions.Credentials.RevokeSelf,
            f.UserKey.Value,
            access);

        f.Credentials
            .Setup(x => x.RevokeAsync(
                access,
                It.Is<RevokeCredentialRequest>(r =>
                    r.Id == credentialId),
                f.HttpContext.RequestAborted))
            .ReturnsAsync(CredentialActionResult.Success());

        var result = await f.Sut.RevokeAsync(f.HttpContext);

        result.Should().BeOfType<NoContent>();
    }

    // =========================================================
    // Begin Reset - Anonymous
    // =========================================================

    [Fact]
    public async Task BeginResetAsync_WhenUnauthenticated_IsAllowed()
    {
        var f = new Fixture(isAuthenticated: false);

        const string identifier = "alice@example.com";

        f.SetJsonBody(new BeginResetCredentialRequest
        {
            Identifier = identifier,
            CredentialType = CredentialType.Password,
            ResetCodeType = ResetCodeType.Token
        });

        var access = TestAccessContext.WithAction(
            UAuthActions.Credentials.BeginResetAnonymous);

        f.SetupAccess(
            UAuthActions.Credentials.BeginResetAnonymous,
            identifier,
            access);

        var serviceResult = new CredentialBeginResetResult();

        f.Credentials
            .Setup(x => x.BeginResetAsync(
                access,
                It.Is<BeginResetCredentialRequest>(r =>
                    r.Identifier == identifier &&
                    r.CredentialType == CredentialType.Password &&
                    r.ResetCodeType == ResetCodeType.Token),
                f.HttpContext.RequestAborted))
            .ReturnsAsync(serviceResult);

        var result = await f.Sut.BeginResetAsync(f.HttpContext);

        var ok = result.Should()
            .BeOfType<Ok<CredentialBeginResetResult>>()
            .Subject;

        ok.Value.Should().BeSameAs(serviceResult);
    }

    // =========================================================
    // Complete Reset - Anonymous
    // =========================================================

    [Fact]
    public async Task CompleteResetAsync_WhenUnauthenticated_IsAllowed()
    {
        var f = new Fixture(isAuthenticated: false);

        const string identifier = "alice@example.com";

        f.SetJsonBody(new CompleteResetCredentialRequest
        {
            Identifier = identifier,
            CredentialType = CredentialType.Password,
            ResetToken = "reset-token",
            NewSecret = "new-password"
        });

        var access = TestAccessContext.WithAction(
            UAuthActions.Credentials.CompleteResetAnonymous);

        f.SetupAccess(
            UAuthActions.Credentials.CompleteResetAnonymous,
            identifier,
            access);

        f.Credentials
            .Setup(x => x.CompleteResetAsync(
                access,
                It.Is<CompleteResetCredentialRequest>(r =>
                    r.Identifier == identifier &&
                    r.ResetToken == "reset-token" &&
                    r.NewSecret == "new-password"),
                f.HttpContext.RequestAborted))
            .ReturnsAsync(CredentialActionResult.Success());

        var result = await f.Sut.CompleteResetAsync(f.HttpContext);

        var ok = result.Should()
            .BeOfType<Ok<CredentialActionResult>>()
            .Subject;

        ok.Value!.IsSuccess.Should().BeTrue();
    }

    // =========================================================
    // GetAll - Admin
    // =========================================================

    [Fact]
    public async Task GetAllAdminAsync_WhenUnauthenticated_ReturnsUnauthorized()
    {
        var f = new Fixture(isAuthenticated: false);

        var result = await f.Sut.GetAllAdminAsync(
            UserKey.New(),
            f.HttpContext);

        result.Should().BeOfType<UnauthorizedHttpResult>();

        f.AccessContextFactory.VerifyNoOtherCalls();
        f.Credentials.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetAllAdminAsync_WhenAuthenticated_UsesListAdminForTargetUser()
    {
        var f = new Fixture();
        var target = UserKey.New();

        var access = f.AdminAccess(
            target,
            UAuthActions.Credentials.ListAdmin);

        f.SetupAccess(
            UAuthActions.Credentials.ListAdmin,
            target.Value,
            access);

        var serviceResult = new CredentialsGetResult();

        f.Credentials
            .Setup(x => x.GetAllAsync(
                access,
                f.HttpContext.RequestAborted))
            .ReturnsAsync(serviceResult);

        var result = await f.Sut.GetAllAdminAsync(
            target,
            f.HttpContext);

        var ok = result.Should()
            .BeOfType<Ok<CredentialsGetResult>>()
            .Subject;

        ok.Value.Should().BeSameAs(serviceResult);
    }

    // =========================================================
    // Add - Admin
    // =========================================================

    [Fact]
    public async Task AddAdminAsync_WhenAuthenticated_UsesAddAdminForTargetUser()
    {
        var f = new Fixture();
        var target = UserKey.New();

        var access = f.AdminAccess(
            target,
            UAuthActions.Credentials.AddAdmin);

        f.SetJsonBody(new AddCredentialRequest
        {
            Secret = "admin-set-password"
        });

        f.SetupAccess(
            UAuthActions.Credentials.AddAdmin,
            target.Value,
            access);

        var serviceResult = CredentialAddResult.Success(
            Guid.NewGuid(),
            CredentialType.Password);

        f.Credentials
            .Setup(x => x.AddAsync(
                access,
                It.Is<AddCredentialRequest>(r =>
                    r.Secret == "admin-set-password"),
                f.HttpContext.RequestAborted))
            .ReturnsAsync(serviceResult);

        var result = await f.Sut.AddAdminAsync(
            target,
            f.HttpContext);

        result.Should().BeOfType<Ok<CredentialAddResult>>();
    }

    // =========================================================
    // Change Secret - Admin
    // =========================================================

    [Fact]
    public async Task ChangeSecretAdminAsync_WhenUnauthenticated_ReturnsUnauthorized()
    {
        var f = new Fixture(isAuthenticated: false);

        var result = await f.Sut.ChangeSecretAdminAsync(
            UserKey.New(),
            f.HttpContext);

        result.Should().BeOfType<UnauthorizedHttpResult>();

        f.AccessContextFactory.VerifyNoOtherCalls();
        f.Credentials.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ChangeSecretAdminAsync_WhenAuthenticated_UsesChangeAdminForTargetUser()
    {
        var f = new Fixture();
        var target = UserKey.New();

        var access = f.AdminAccess(
            target,
            UAuthActions.Credentials.ChangeAdmin);

        f.SetJsonBody(new ChangeCredentialRequest
        {
            NewSecret = "new-admin-password"
        });

        f.SetupAccess(
            UAuthActions.Credentials.ChangeAdmin,
            target.Value,
            access);

        var serviceResult =
            CredentialChangeResult.Success(CredentialType.Password);

        f.Credentials
            .Setup(x => x.ChangeSecretAsync(
                access,
                It.Is<ChangeCredentialRequest>(r =>
                    r.NewSecret == "new-admin-password"),
                f.HttpContext.RequestAborted))
            .ReturnsAsync(serviceResult);

        var result = await f.Sut.ChangeSecretAdminAsync(
            target,
            f.HttpContext);

        result.Should().BeOfType<Ok<CredentialChangeResult>>();
    }

    // =========================================================
    // Revoke - Admin
    // =========================================================

    [Fact]
    public async Task RevokeAdminAsync_WhenAuthenticated_UsesRevokeAdminAndReturnsNoContent()
    {
        var f = new Fixture();
        var target = UserKey.New();
        var credentialId = Guid.NewGuid();

        var access = f.AdminAccess(
            target,
            UAuthActions.Credentials.RevokeAdmin);

        f.SetJsonBody(new RevokeCredentialRequest
        {
            Id = credentialId
        });

        f.SetupAccess(
            UAuthActions.Credentials.RevokeAdmin,
            target.Value,
            access);

        f.Credentials
            .Setup(x => x.RevokeAsync(
                access,
                It.Is<RevokeCredentialRequest>(r =>
                    r.Id == credentialId),
                f.HttpContext.RequestAborted))
            .ReturnsAsync(CredentialActionResult.Success());

        var result = await f.Sut.RevokeAdminAsync(
            target,
            f.HttpContext);

        result.Should().BeOfType<NoContent>();
    }

    // =========================================================
    // Delete - Admin
    // =========================================================

    [Fact]
    public async Task DeleteAdminAsync_WhenAuthenticated_ForwardsCredentialIdAndReturnsNoContent()
    {
        var f = new Fixture();
        var target = UserKey.New();
        var credentialId = Guid.NewGuid();

        var access = f.AdminAccess(
            target,
            UAuthActions.Credentials.DeleteAdmin);

        f.SetJsonBody(new DeleteCredentialRequest
        {
            Id = credentialId
        });

        f.SetupAccess(
            UAuthActions.Credentials.DeleteAdmin,
            target.Value,
            access);

        f.Credentials
            .Setup(x => x.DeleteAsync(
                access,
                It.Is<DeleteCredentialRequest>(r =>
                    r.Id == credentialId),
                f.HttpContext.RequestAborted))
            .ReturnsAsync(CredentialActionResult.Success());

        var result = await f.Sut.DeleteAdminAsync(
            target,
            f.HttpContext);

        result.Should().BeOfType<NoContent>();

        f.Credentials.Verify(
            x => x.DeleteAsync(
                access,
                It.Is<DeleteCredentialRequest>(r =>
                    r.Id == credentialId),
                f.HttpContext.RequestAborted),
            Times.Once);
    }

    // =========================================================
    // Begin Reset - Admin
    // =========================================================


    [Fact]
    public async Task BeginResetAdminAsync_WhenAuthenticated_UsesTargetUserAsResourceId()
    {
        var f = new Fixture();
        var target = UserKey.New();

        var access = f.AdminAccess(
            target,
            UAuthActions.Credentials.BeginResetAdmin);

        f.SetJsonBody(new BeginResetCredentialRequest
        {
            Identifier = "alice@example.com",
            CredentialType = CredentialType.Password,
            ResetCodeType = ResetCodeType.Token
        });

        f.SetupAccess(
            UAuthActions.Credentials.BeginResetAdmin,
            target.Value,
            access);

        var expected = new CredentialBeginResetResult();

        f.Credentials
            .Setup(x => x.BeginResetAsync(
                access,
                It.IsAny<BeginResetCredentialRequest>(),
                f.HttpContext.RequestAborted))
            .ReturnsAsync(expected);

        var result = await f.Sut.BeginResetAdminAsync(
            target,
            f.HttpContext);

        var ok = result.Should()
            .BeOfType<Ok<CredentialBeginResetResult>>()
            .Subject;

        ok.Value.Should().BeSameAs(expected);

        f.Credentials.Verify(x => x.BeginResetAsync(
            access,
            It.Is<BeginResetCredentialRequest>(r =>
                r.Identifier == "alice@example.com" &&
                r.CredentialType == CredentialType.Password &&
                r.ResetCodeType == ResetCodeType.Token),
            f.HttpContext.RequestAborted),
            Times.Once);
    }

    // =========================================================
    // Complete Reset - Admin
    // =========================================================


    [Fact]
    public async Task CompleteResetAdminAsync_WhenAuthenticated_UsesTargetUserAsResourceId()
    {
        var f = new Fixture();
        var target = UserKey.New();

        var access = f.AdminAccess(
            target,
            UAuthActions.Credentials.CompleteResetAdmin);

        f.SetJsonBody(new CompleteResetCredentialRequest
        {
            Identifier = "alice@example.com",
            CredentialType = CredentialType.Password,
            ResetToken = "token",
            NewSecret = "new-password"
        });

        f.SetupAccess(
            UAuthActions.Credentials.CompleteResetAdmin,
            target.Value,
            access);

        var expected = CredentialActionResult.Success();

        f.Credentials
            .Setup(x => x.CompleteResetAsync(
                access,
                It.IsAny<CompleteResetCredentialRequest>(),
                f.HttpContext.RequestAborted))
            .ReturnsAsync(expected);

        var result = await f.Sut.CompleteResetAdminAsync(
            target,
            f.HttpContext);

        var ok = result.Should()
            .BeOfType<Ok<CredentialActionResult>>()
            .Subject;

        ok.Value.Should().BeSameAs(expected);

        f.Credentials.Verify(x => x.CompleteResetAsync(
            access,
            It.Is<CompleteResetCredentialRequest>(r =>
                r.Identifier == "alice@example.com" &&
                r.ResetToken == "token" &&
                r.NewSecret == "new-password"),
            f.HttpContext.RequestAborted),
            Times.Once);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CredentialLifecycle_WhenUnauthenticated_ReturnsUnauthorized(bool purge)
    {
        var f = new Fixture(isAuthenticated: false);
        var target = UserKey.New();

        var result = purge
            ? await f.Sut.PurgeAdminAsync(
                target, f.HttpContext)
            : await f.Sut.RestoreAdminAsync(
                target, f.HttpContext);

        result.Should().BeOfType<UnauthorizedHttpResult>();

        f.AccessContextFactory.VerifyNoOtherCalls();
        f.Credentials.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CredentialLifecycle_WhenSuccessful_ReturnsNoContent(
    bool purge)
    {
        var f = new Fixture();
        var target = UserKey.New();
        var credentialId = Guid.NewGuid();

        f.HttpContext.RequestAborted =
            TestContext.Current.CancellationToken;

        var ct = f.HttpContext.RequestAborted;

        var action = purge
            ? UAuthActions.Credentials.PurgeAdmin
            : UAuthActions.Credentials.RestoreAdmin;

        var access = f.AdminAccess(target, action);

        f.SetupAccess(
            action,
            target.Value,
            access);

        if (purge)
        {
            f.SetJsonBody(new PurgeCredentialRequest
            {
                Id = credentialId
            });

            f.Credentials
                .Setup(x => x.PurgeAsync(
                    access,
                    credentialId,
                    ct))
                .ReturnsAsync(
                    CredentialActionResult.Success());
        }
        else
        {
            f.SetJsonBody(new RestoreCredentialRequest
            {
                Id = credentialId
            });

            f.Credentials
                .Setup(x => x.RestoreAsync(
                    access,
                    credentialId,
                    ct))
                .ReturnsAsync(
                    CredentialActionResult.Success());
        }

        var result = purge
            ? await f.Sut.PurgeAdminAsync(
                target, f.HttpContext)
            : await f.Sut.RestoreAdminAsync(
                target, f.HttpContext);

        result.Should().BeOfType<NoContent>();

        f.AccessContextFactory.Verify(x => x.CreateAsync(
            f.Flow,
            action,
            "credentials",
            target.Value,
            null,
            default),
            Times.Once);

        if (purge)
        {
            f.Credentials.Verify(x => x.PurgeAsync(
                access,
                credentialId,
                ct),
                Times.Once);
        }
        else
        {
            f.Credentials.Verify(x => x.RestoreAsync(
                access,
                credentialId,
                ct),
                Times.Once);
        }

        f.AccessContextFactory.VerifyNoOtherCalls();
        f.Credentials.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false, "credential_not_found", 404)]
    [InlineData(true, "credential_not_found", 404)]
    [InlineData(false, "restore_rejected", 400)]
    [InlineData(true, "purge_rejected", 400)]
    [InlineData(false, null, 400)]
    [InlineData(true, null, 400)]
    public async Task CredentialLifecycle_WhenServiceFails_MapsProblemDetails(
    bool purge,
    string? error,
    int expectedStatusCode)
    {
        var f = new Fixture();
        var target = UserKey.New();
        var credentialId = Guid.NewGuid();

        f.HttpContext.RequestAborted =
            TestContext.Current.CancellationToken;

        var ct = f.HttpContext.RequestAborted;

        var action = purge
            ? UAuthActions.Credentials.PurgeAdmin
            : UAuthActions.Credentials.RestoreAdmin;

        var access = f.AdminAccess(target, action);

        f.SetupAccess(
            action,
            target.Value,
            access);

        var serviceResult = new CredentialActionResult
        {
            IsSuccess = false,
            Error = error
        };

        if (purge)
        {
            f.SetJsonBody(new PurgeCredentialRequest
            {
                Id = credentialId
            });

            f.Credentials
                .Setup(x => x.PurgeAsync(
                    access,
                    credentialId,
                    ct))
                .ReturnsAsync(serviceResult);
        }
        else
        {
            f.SetJsonBody(new RestoreCredentialRequest
            {
                Id = credentialId
            });

            f.Credentials
                .Setup(x => x.RestoreAsync(
                    access,
                    credentialId,
                    ct))
                .ReturnsAsync(serviceResult);
        }

        var result = purge
            ? await f.Sut.PurgeAdminAsync(
                target, f.HttpContext)
            : await f.Sut.RestoreAdminAsync(
                target, f.HttpContext);

        var problem = result.Should()
            .BeOfType<ProblemHttpResult>()
            .Subject;

        problem.StatusCode.Should().Be(expectedStatusCode);

        problem.ProblemDetails.Status.Should()
            .Be(expectedStatusCode);

        problem.ProblemDetails.Detail.Should()
            .Be(error ?? "credential_action_failed");

        var expectedTitle =
            expectedStatusCode == StatusCodes.Status404NotFound
                ? "Credential not found"
                : "Credential action failed";

        problem.ProblemDetails.Title.Should()
            .Be(expectedTitle);

        f.AccessContextFactory.Verify(x => x.CreateAsync(
            f.Flow,
            action,
            "credentials",
            target.Value,
            null,
            default),
            Times.Once);

        if (purge)
        {
            f.Credentials.Verify(x => x.PurgeAsync(
                access,
                credentialId,
                ct),
                Times.Once);
        }
        else
        {
            f.Credentials.Verify(x => x.RestoreAsync(
                access,
                credentialId,
                ct),
                Times.Once);
        }

        f.AccessContextFactory.VerifyNoOtherCalls();
        f.Credentials.VerifyNoOtherCalls();
    }

    // =========================================================
    // Fixture
    // =========================================================

    private sealed class Fixture
    {
        public Mock<IAuthFlowContextAccessor> AuthFlow { get; }
            = new(MockBehavior.Strict);

        public Mock<IAccessContextFactory> AccessContextFactory { get; }
            = new(MockBehavior.Strict);

        public Mock<ICredentialManagementService> Credentials { get; }
            = new(MockBehavior.Strict);

        public DefaultHttpContext HttpContext { get; } = new();

        public UserKey UserKey { get; } = UserKey.New();

        public AuthFlowContext Flow { get; }

        public CredentialEndpointHandler Sut { get; }

        public Fixture(bool isAuthenticated = true)
        {
            Flow = AuthFlowTestFactory.CreateLogin(
                isAuthenticated: isAuthenticated,
                userKey: isAuthenticated ? UserKey : null);

            AuthFlow
                .SetupGet(x => x.Current)
                .Returns(Flow);

            Sut = new CredentialEndpointHandler(
                AuthFlow.Object,
                AccessContextFactory.Object,
                Credentials.Object);
        }

        public AccessContext SelfAccess(string action)
            => TestAccessContext.ForUser(
                UserKey,
                action,
                resource: "credentials");

        public AccessContext AdminAccess(
            UserKey target,
            string action)
            => TestAccessContext.ForTargetUser(
                UserKey,
                target,
                action,
                resource: "credentials");

        public void SetupAccess(
            string action,
            string resourceId,
            AccessContext result)
        {
            AccessContextFactory
                .Setup(x => x.CreateAsync(
                    Flow,
                    action,
                    "credentials",
                    resourceId,
                    null,
                    default))
                .ReturnsAsync(result);
        }

        public void SetJsonBody<T>(T value)
        {
            var json = JsonSerializer.Serialize(
                value,
                new JsonSerializerOptions(JsonSerializerDefaults.Web));

            var bytes = Encoding.UTF8.GetBytes(json);

            HttpContext.Request.Body =
                new MemoryStream(bytes);

            HttpContext.Request.ContentType =
                "application/json";

            HttpContext.Request.ContentLength =
                bytes.Length;
        }

        private static IResult MapCredentialActionFailure(
    CredentialActionResult result)
        {
            var reason = result.Error ?? "credential_action_failed";

            return reason switch
            {
                "credential_not_found" => Results.Problem(
                    statusCode: StatusCodes.Status404NotFound,
                    title: "Credential not found",
                    detail: reason),

                _ => Results.Problem(
                    statusCode: StatusCodes.Status400BadRequest,
                    title: "Credential action failed",
                    detail: reason)
            };
        }
    }
}
