using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Server;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Endpoints;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.RateLimiting;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using System.Security.Claims;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class ValidateEndpointHandlerTests
{
    private static readonly DateTimeOffset Now = new(2026, 9, 20, 12, 0, 0, TimeSpan.Zero);

    // =====================================================================
    // Missing / unsupported credential
    // =====================================================================

    [Fact]
    public async Task ValidateAsync_WhenCredentialIsMissing_ReturnsUnauthorizedNotFound()
    {
        var fixture = CreateFixture();

        fixture.CredentialResolver
            .Setup(x => x.ResolveAsync(
                fixture.HttpContext,
                fixture.Flow.EffectiveMode,
                fixture.Flow.Response))
            .ReturnsAsync((TransportCredential?)null);

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        var json = result.Should()
            .BeOfType<JsonHttpResult<AuthValidationResult>>()
            .Subject;

        json.StatusCode.Should()
            .Be(StatusCodes.Status401Unauthorized);

        json.Value.Should().NotBeNull();
        json.Value!.State.Should()
            .Be(SessionState.NotFound);

        json.Value.IsValid.Should().BeFalse();
        json.Value.Snapshot.Should().BeNull();

        fixture.SessionValidator.VerifyNoOtherCalls();
        fixture.SnapshotFactory.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_WhenCredentialKindIsAccessToken_ReturnsUnauthorizedUnsupported()
    {
        var fixture = CreateFixture();

        var credential = new TransportCredential
        {
            Kind = TransportCredentialKind.AccessToken,
            Value = "access-token",
            TenantId = fixture.Flow.Tenant.Value,
            Device = TestDevice.DefaultDeviceInfo()
        };

        fixture.CredentialResolver
            .Setup(x => x.ResolveAsync(
                fixture.HttpContext,
                fixture.Flow.EffectiveMode,
                fixture.Flow.Response))
            .ReturnsAsync(credential);

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        var json = result.Should()
            .BeOfType<JsonHttpResult<AuthValidationResult>>()
            .Subject;

        json.StatusCode.Should()
            .Be(StatusCodes.Status401Unauthorized);

        json.Value.Should().NotBeNull();
        json.Value!.State.Should()
            .Be(SessionState.Unsupported);

        json.Value.Snapshot.Should().BeNull();

        fixture.SessionValidator.VerifyNoOtherCalls();
        fixture.SnapshotFactory.VerifyNoOtherCalls();
    }

    // =====================================================================
    // Invalid session credential
    // =====================================================================

    [Fact]
    public async Task ValidateAsync_WhenSessionCredentialCannotBeParsed_ReturnsUnauthorizedInvalid()
    {
        var fixture = CreateFixture();

        var credential = new TransportCredential
        {
            Kind = TransportCredentialKind.Session,
            Value = "invalid",
            TenantId = fixture.Flow.Tenant.Value,
            Device = TestDevice.DefaultDeviceInfo()
        };

        fixture.CredentialResolver
            .Setup(x => x.ResolveAsync(
                fixture.HttpContext,
                fixture.Flow.EffectiveMode,
                fixture.Flow.Response))
            .ReturnsAsync(credential);

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        var json = result.Should()
            .BeOfType<JsonHttpResult<AuthValidationResult>>()
            .Subject;

        json.StatusCode.Should()
            .Be(StatusCodes.Status401Unauthorized);

        json.Value.Should().NotBeNull();
        json.Value!.State.Should()
            .Be(SessionState.Invalid);

        json.Value.IsValid.Should().BeFalse();
        json.Value.Snapshot.Should().BeNull();

        fixture.SessionValidator.VerifyNoOtherCalls();
        fixture.SnapshotFactory.VerifyNoOtherCalls();
    }

    // =====================================================================
    // Session validation context
    // =====================================================================

    [Fact]
    public async Task ValidateAsync_WhenSessionCredentialIsValid_PassesExpectedContextToValidator()
    {
        var fixture = CreateFixture();

        var sessionId =
            TestIds.Session("validate-session");

        SetupSessionCredential(
            fixture,
            sessionId);

        SessionValidationContext? capturedContext = null;
        CancellationToken capturedToken = default;

        var validation = CreateActiveValidation(
            fixture.Flow.Tenant,
            sessionId);

        fixture.SessionValidator
            .Setup(x => x.ValidateSessionAsync(
                It.IsAny<SessionValidationContext>(),
                fixture.CancellationToken))
            .Callback<SessionValidationContext, CancellationToken>(
                (context, ct) =>
                {
                    capturedContext = context;
                    capturedToken = ct;
                })
            .ReturnsAsync(validation);

        fixture.SnapshotFactory
            .Setup(x => x.CreateAsync(
                validation,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((AuthStateSnapshot?)null);

        await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        capturedContext.Should().NotBeNull();

        capturedContext!.SessionId.Should()
            .Be(sessionId);

        capturedContext.Tenant.Should()
            .Be(fixture.Flow.Tenant);

        capturedContext.Now.Should()
            .Be(Now);

        capturedContext.Device.Should()
            .Be(fixture.Flow.Device);

        capturedToken.Should()
            .Be(fixture.CancellationToken);
    }

    // =====================================================================
    // Missing UserKey
    // =====================================================================

    [Fact]
    public async Task ValidateAsync_WhenValidationIsInvalidWithoutUserKey_ReturnsOkInvalid()
    {
        var fixture = CreateFixture();

        var sessionId =
            TestIds.Session("missing-user-session");

        SetupSessionCredential(
            fixture,
            sessionId);

        var validation =
            SessionValidationResult.Invalid(
                SessionState.Invalid,
                userKey: null,
                sessionId: sessionId);

        fixture.SessionValidator
            .Setup(x => x.ValidateSessionAsync(
                It.Is<SessionValidationContext>(
                    c => c.SessionId == sessionId),
                fixture.CancellationToken))
            .ReturnsAsync(validation);

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        var ok = result.Should()
            .BeOfType<Ok<AuthValidationResult>>()
            .Subject;

        ok.Value.Should().NotBeNull();

        ok.Value!.State.Should()
            .Be(SessionState.Invalid);

        ok.Value.IsValid.Should().BeFalse();

        ok.Value.Snapshot.Should().BeNull();

        fixture.SnapshotFactory.Verify(
            x => x.CreateAsync(
                It.IsAny<SessionValidationResult>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    // =====================================================================
    // Successful validation
    // =====================================================================

    [Fact]
    public async Task ValidateAsync_WhenSessionIsValid_ReturnsOkActiveWithSnapshot()
    {
        var fixture = CreateFixture();

        var sessionId =
            TestIds.Session("active-session");

        SetupSessionCredential(
            fixture,
            sessionId);

        var validation = CreateActiveValidation(
            fixture.Flow.Tenant,
            sessionId);

        var snapshot = CreateSnapshot(
            fixture.Flow.Tenant,
            validation.UserKey!.Value);

        fixture.SessionValidator
            .Setup(x => x.ValidateSessionAsync(
                It.IsAny<SessionValidationContext>(),
                fixture.CancellationToken))
            .ReturnsAsync(validation);

        fixture.SnapshotFactory
            .Setup(x => x.CreateAsync(
                validation,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(snapshot);

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        var ok = result.Should()
            .BeOfType<Ok<AuthValidationResult>>()
            .Subject;

        ok.Value.Should().NotBeNull();

        var value = ok.Value!;

        value.State.Should()
            .Be(SessionState.Active);

        value.IsValid.Should().BeTrue();

        value.Snapshot.Should()
            .BeSameAs(snapshot);

        value.ChainId.Should()
            .Be(validation.ChainId!);

        value.RootId.Should()
            .Be(validation.RootId!);

        fixture.SnapshotFactory.Verify(
            x => x.CreateAsync(
                validation,
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    // =====================================================================
    // Current invalid-state behavior
    // =====================================================================

    [Fact]
    public async Task ValidateAsync_WhenValidationIsInvalidButContainsUserKey_ReturnsOkWithValidationState()
    {
        var fixture = CreateFixture();

        var sessionId =
            TestIds.Session("revoked-session");

        var userKey =
            UserKey.New();

        SetupSessionCredential(
            fixture,
            sessionId);

        var validation =
            SessionValidationResult.Invalid(
                SessionState.Revoked,
                userKey: userKey,
                sessionId: sessionId);

        fixture.SessionValidator
            .Setup(x => x.ValidateSessionAsync(
                It.IsAny<SessionValidationContext>(),
                fixture.CancellationToken))
            .ReturnsAsync(validation);

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        var ok = result.Should()
            .BeOfType<Ok<AuthValidationResult>>()
            .Subject;

        ok.Value.Should().NotBeNull();

        var value = ok.Value!;

        value.State.Should()
            .Be(SessionState.Revoked);

        value.IsValid.Should().BeFalse();

        value.Snapshot.Should().BeNull();

        fixture.SnapshotFactory.Verify(
            x => x.CreateAsync(
                It.IsAny<SessionValidationResult>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    // =====================================================================
    // CancellationToken
    // =====================================================================

    [Fact]
    public async Task ValidateAsync_PropagatesCancellationTokenToSessionValidator()
    {
        var fixture = CreateFixture();

        var sessionId =
            TestIds.Session("cancellation-session");

        SetupSessionCredential(
            fixture,
            sessionId);

        var validation = CreateActiveValidation(
            fixture.Flow.Tenant,
            sessionId);

        fixture.SessionValidator
            .Setup(x => x.ValidateSessionAsync(
                It.IsAny<SessionValidationContext>(),
                fixture.CancellationToken))
            .ReturnsAsync(validation);

        fixture.SnapshotFactory
            .Setup(x => x.CreateAsync(
                validation,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((AuthStateSnapshot?)null);

        await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        fixture.SessionValidator.Verify(
            x => x.ValidateSessionAsync(
                It.IsAny<SessionValidationContext>(),
                fixture.CancellationToken),
            Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_WhenValidationIsActiveButHasNoUserKey_ReturnsUnauthorizedInvalid()
    {
        var fixture = CreateFixture();

        var sessionId =
            TestIds.Session("active-without-user");

        SetupSessionCredential(
            fixture,
            sessionId);

        var validation =
            SessionValidationResult.Active(
                tenant: fixture.Flow.Tenant,
                userKey: null,
                sessionId: sessionId,
                chainId: SessionChainId.New(),
                rootId: SessionRootId.New(),
                claims: ClaimsSnapshot.Empty,
                authenticatedAt: Now);

        fixture.SessionValidator
            .Setup(x => x.ValidateSessionAsync(
                It.IsAny<SessionValidationContext>(),
                fixture.CancellationToken))
            .ReturnsAsync(validation);

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        var json = result.Should()
            .BeOfType<JsonHttpResult<AuthValidationResult>>()
            .Subject;

        json.StatusCode.Should()
            .Be(StatusCodes.Status401Unauthorized);

        json.Value.Should().NotBeNull();

        json.Value!.State.Should()
            .Be(SessionState.Invalid);

        json.Value.IsValid.Should().BeFalse();
        json.Value.Snapshot.Should().BeNull();

        fixture.SnapshotFactory.Verify(
            x => x.CreateAsync(
                It.IsAny<SessionValidationResult>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }


    [Fact]
    public async Task ValidateAsync_PureJwt_NoCredential_ReturnsUnauthorizedNotFound()
    {
        var fixture = CreatePureJwtFixture(
            AuthenticateResult.NoResult());

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            TestContext.Current.CancellationToken);

        var json = result.Should()
            .BeOfType<JsonHttpResult<AuthValidationResult>>()
            .Subject;

        json.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        json.Value!.State.Should().Be(SessionState.NotFound);
        json.Value.Snapshot.Should().BeNull();

        fixture.CredentialResolver.VerifyNoOtherCalls();
        fixture.SessionValidator.VerifyNoOtherCalls();
        fixture.SnapshotFactory.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_PureJwt_AuthenticationFails_ReturnsUnauthorizedInvalid()
    {
        var fixture = CreatePureJwtFixture(
            AuthenticateResult.Fail("Invalid access token"));

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            TestContext.Current.CancellationToken);

        var json = result.Should()
            .BeOfType<JsonHttpResult<AuthValidationResult>>()
            .Subject;

        json.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        json.Value!.State.Should().Be(SessionState.Invalid);
        json.Value.Snapshot.Should().BeNull();

        fixture.CredentialResolver.VerifyNoOtherCalls();
        fixture.SessionValidator.VerifyNoOtherCalls();
        fixture.SnapshotFactory.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_PureJwt_UnauthenticatedPrincipal_ReturnsUnauthorizedInvalid()
    {
        var principal = new ClaimsPrincipal(
            new ClaimsIdentity(new[]
            {
            new Claim(ClaimTypes.NameIdentifier, UserKey.New().Value)
            }));

        var fixture = CreatePureJwtFixture(JwtSuccess(principal));

        var result = await fixture.Sut.ValidateAsync(fixture.HttpContext, TestContext.Current.CancellationToken);

        var json = result.Should()
            .BeOfType<JsonHttpResult<AuthValidationResult>>()
            .Subject;

        json.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        json.Value!.State.Should().Be(SessionState.Invalid);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public async Task ValidateAsync_PureJwt_InvalidSubject_ReturnsUnauthorizedInvalid(string? subject)
    {
        var claims = subject is null
            ? Array.Empty<Claim>()
            : new[] { new Claim(ClaimTypes.NameIdentifier, subject) };

        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, UAuthConstants.SchemeDefaults.GlobalScheme));
        var fixture = CreatePureJwtFixture(JwtSuccess(principal));
        var result = await fixture.Sut.ValidateAsync(fixture.HttpContext, TestContext.Current.CancellationToken);

        var json = result.Should().BeOfType<JsonHttpResult<AuthValidationResult>>().Subject;

        json.StatusCode.Should().Be(StatusCodes.Status401Unauthorized);
        json.Value!.State.Should().Be(SessionState.Invalid);
        json.Value.Snapshot.Should().BeNull();
    }

    [Fact]
    public async Task ValidateAsync_PureJwt_ValidPrincipal_ReturnsActiveSnapshot()
    {
        var userKey = UserKey.New();

        var principal = new ClaimsPrincipal(
            new ClaimsIdentity(
                new[]
                {
                new Claim(ClaimTypes.NameIdentifier, userKey.Value),
                new Claim("uauth:permission", "users.read"),
                new Claim("uauth:role", "admin")
                },
                UAuthConstants.SchemeDefaults.GlobalScheme));

        var fixture = CreatePureJwtFixture(JwtSuccess(principal));

        var result = await fixture.Sut.ValidateAsync(fixture.HttpContext, TestContext.Current.CancellationToken);

        var ok = result.Should()
            .BeOfType<Ok<AuthValidationResult>>()
            .Subject;

        ok.Value.Should().NotBeNull();
        ok.Value!.State.Should().Be(SessionState.Active);
        ok.Value.IsValid.Should().BeTrue();

        var snapshot = ok.Value.Snapshot;

        snapshot.Should().NotBeNull();
        snapshot!.Identity.Should().NotBeNull();
        snapshot.Identity!.UserKey.Should().Be(userKey);
        snapshot.Identity.Tenant.Should().Be(fixture.Flow.Tenant);
        snapshot.Identity.SessionState.Should().BeNull();
        snapshot.Identity.UserStatus.Should().Be(UserStatus.Unknown);

        snapshot.Claims.Claims["uauth:permission"]
            .Should().Contain("users.read");

        fixture.CredentialResolver.VerifyNoOtherCalls();
        fixture.SessionValidator.VerifyNoOtherCalls();
        fixture.SnapshotFactory.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("Standard")]
    [InlineData("standard")]
    [InlineData("0")]
    public async Task ValidateAsync_SemiHybrid_Standard_ShouldNotValidateLineage(string? requirement)
    {
        var fixture = CreateSemiHybridFixture(
            out var userKey,
            out _);

        if (requirement is not null)
        {
            fixture.HttpContext.Request.Headers[
                UAuthConstants.Headers.Validation] = requirement;
        }

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        var ok = Assert.IsType<Ok<AuthValidationResult>>(result);

        Assert.NotNull(ok.Value);
        Assert.True(ok.Value.IsValid);

        Assert.Equal(
            SessionState.Active,
            ok.Value.State);

        Assert.Equal(
            UAuthValidationRequirement.Standard,
            ok.Value.Validation);

        Assert.NotNull(ok.Value.Snapshot);
        Assert.NotNull(ok.Value.Snapshot.Identity);

        Assert.Equal(
            userKey,
            ok.Value.Snapshot.Identity.UserKey);

        Assert.Equal(
            fixture.Flow.Tenant,
            ok.Value.Snapshot.Identity.Tenant);

        Assert.Null(ok.Value.ChainId);
        Assert.Null(ok.Value.RootId);

        fixture.CredentialResolver.VerifyNoOtherCalls();
        fixture.SessionValidator.VerifyNoOtherCalls();
        fixture.LineageValidator.VerifyNoOtherCalls();
        fixture.SnapshotFactory.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData("")]
    [InlineData("Invalid")]
    [InlineData("Unknown")]
    [InlineData("-1")]
    [InlineData("1")]
    [InlineData("999")]
    public async Task ValidateAsync_InvalidValidationHeader_ShouldReturnBadRequest(string header)
    {
        var fixture = CreateSemiHybridFixture(out _, out _);

        fixture.HttpContext.Request.Headers[
            UAuthConstants.Headers.Validation] = header;

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        Assert.IsType<BadRequest>(result);

        fixture.LineageValidator.VerifyNoOtherCalls();
        fixture.SnapshotFactory.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_MultipleValidationHeaders_ShouldReturnBadRequest()
    {
        var fixture = CreateSemiHybridFixture(out _, out _);

        fixture.HttpContext.Request.Headers[
            UAuthConstants.Headers.Validation] =
                new Microsoft.Extensions.Primitives.StringValues(
                    new[] { "Standard", "HubValidated" });

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        Assert.IsType<BadRequest>(result);

        fixture.LineageValidator.VerifyNoOtherCalls();
        fixture.SnapshotFactory.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ValidateAsync_PureJwt_HubValidated_ShouldReturnBadRequest(bool configuredRequirement)
    {
        var principal = new ClaimsPrincipal(
            new ClaimsIdentity(
                new[]
                {
                new Claim(
                    ClaimTypes.NameIdentifier,
                    UserKey.New().Value)
                },
                UAuthConstants.SchemeDefaults.GlobalScheme));

        var fixture = CreatePureJwtFixture(
            JwtSuccess(principal));

        if (configuredRequirement)
        {
            fixture.Flow.Options.Validation.Default =
                UAuthValidationRequirement.HubValidated;
        }
        else
        {
            fixture.HttpContext.Request.Headers[
                UAuthConstants.Headers.Validation] =
                    "HubValidated";
        }

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        Assert.IsType<BadRequest>(result);

        fixture.CredentialResolver.VerifyNoOtherCalls();
        fixture.SessionValidator.VerifyNoOtherCalls();
        fixture.LineageValidator.VerifyNoOtherCalls();
        fixture.SnapshotFactory.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData("HubValidated")]
    [InlineData("hubvalidated")]
    [InlineData("10")]
    public async Task ValidateAsync_SemiHybrid_HubValidated_ShouldReturnAuthoritativeSnapshot(string requirement)
    {
        var fixture = CreateSemiHybridFixture(out var userKey, out var sessionId);

        fixture.HttpContext.Request.Headers[UAuthConstants.Headers.Validation] = requirement;

        var validation = CreateSemiHybridLineage(fixture, userKey, sessionId);

        var snapshot = CreateAuthoritativeSnapshot(fixture, userKey);

        SessionValidationContext? captured = null;

        fixture.LineageValidator
            .Setup(x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionCredentialPurpose.MetadataOnly,
                fixture.CancellationToken))
            .Callback<
                SessionValidationContext,
                SessionCredentialPurpose,
                CancellationToken>(
                (context, _, _) => captured = context)
            .ReturnsAsync(validation);

        fixture.SnapshotFactory
            .Setup(x => x.CreateAsync(
                validation,
                fixture.CancellationToken))
            .ReturnsAsync(snapshot);

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        var ok = Assert.IsType<Ok<AuthValidationResult>>(result);

        Assert.NotNull(ok.Value);
        Assert.True(ok.Value.IsValid);

        Assert.Equal(
            SessionState.Active,
            ok.Value.State);

        Assert.Equal(
            UAuthValidationRequirement.HubValidated,
            ok.Value.Validation);

        Assert.Equal(
            validation.ChainId,
            ok.Value.ChainId);

        Assert.Equal(
            validation.RootId,
            ok.Value.RootId);

        Assert.Equal(
            validation.BoundDeviceId,
            ok.Value.BoundDeviceId);

        Assert.Same(snapshot, ok.Value.Snapshot);

        Assert.NotNull(captured);
        Assert.Equal(sessionId, captured.SessionId);
        Assert.Equal(fixture.Flow.Tenant, captured.Tenant);
        Assert.Equal(fixture.Flow.Device, captured.Device);
        Assert.Equal(Now, captured.Now);

        Assert.Same(
            fixture.Flow.Options.Session,
            captured.SessionOptions);

        fixture.LineageValidator.Verify(
            x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionCredentialPurpose.MetadataOnly,
                fixture.CancellationToken),
            Times.Once);

        fixture.SnapshotFactory.Verify(
            x => x.CreateAsync(
                validation,
                fixture.CancellationToken),
            Times.Once);

        fixture.CredentialResolver.VerifyNoOtherCalls();
        fixture.SessionValidator.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(SessionState.Revoked)]
    [InlineData(SessionState.Expired)]
    [InlineData(SessionState.NotFound)]
    [InlineData(SessionState.Invalid)]
    [InlineData(SessionState.SecurityMismatch)]
    [InlineData(SessionState.DeviceMismatch)]
    public async Task ValidateAsync_SemiHybrid_InvalidLineage_ShouldReturnInvalidState(SessionState state)
    {
        var fixture = CreateSemiHybridFixture(
            out _,
            out _);

        fixture.HttpContext.Request.Headers[
            UAuthConstants.Headers.Validation] =
                "HubValidated";

        SetupSemiHybridLineage(
            fixture,
            SessionValidationResult.Invalid(state));

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        var ok = Assert.IsType<Ok<AuthValidationResult>>(result);

        Assert.NotNull(ok.Value);
        Assert.Equal(state, ok.Value.State);
        Assert.False(ok.Value.IsValid);
        Assert.Null(ok.Value.Snapshot);

        fixture.SnapshotFactory.VerifyNoOtherCalls();
        fixture.CredentialResolver.VerifyNoOtherCalls();
        fixture.SessionValidator.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData("missing-snapshot")]
    [InlineData("missing-identity")]
    [InlineData("unknown-user-status")]
    public async Task ValidateAsync_SemiHybrid_InvalidSnapshot_ShouldReturnUnauthorized(string failure)
    {
        var fixture = CreateSemiHybridFixture(
            out var userKey,
            out var sessionId);

        fixture.HttpContext.Request.Headers[
            UAuthConstants.Headers.Validation] =
                "HubValidated";

        var validation = CreateSemiHybridLineage(
            fixture,
            userKey,
            sessionId);

        SetupSemiHybridLineage(fixture, validation);

        AuthStateSnapshot? snapshot = failure switch
        {
            "missing-snapshot" => null,

            "missing-identity" => new AuthStateSnapshot
            {
                Identity = null!,
                Claims = ClaimsSnapshot.Empty
            },

            "unknown-user-status" => new AuthStateSnapshot
            {
                Identity = new AuthIdentitySnapshot
                {
                    UserKey = userKey,
                    Tenant = fixture.Flow.Tenant,
                    AuthenticatedAt = Now,
                    SessionState = SessionState.Active,
                    UserStatus = UserStatus.Unknown
                },
                Claims = ClaimsSnapshot.Empty
            },

            _ => throw new ArgumentOutOfRangeException(
                nameof(failure))
        };

        fixture.SnapshotFactory
            .Setup(x => x.CreateAsync(
                validation,
                fixture.CancellationToken))
            .ReturnsAsync(snapshot);

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        var json =
            Assert.IsType<JsonHttpResult<AuthValidationResult>>(
                result);

        Assert.Equal(
            StatusCodes.Status401Unauthorized,
            json.StatusCode);

        Assert.NotNull(json.Value);
        Assert.Equal(SessionState.Invalid, json.Value.State);
        Assert.False(json.Value.IsValid);
        Assert.Null(json.Value.Snapshot);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("Standard")]
    [InlineData("HubValidated")]
    public async Task ValidateAsync_ConfiguredHubValidation_CannotBeDowngraded(string? requested)
    {
        var fixture = CreateSemiHybridFixture(
            out var userKey,
            out var sessionId);

        fixture.Flow.Options.Validation.Default =
            UAuthValidationRequirement.HubValidated;

        if (requested is not null)
        {
            fixture.HttpContext.Request.Headers[
                UAuthConstants.Headers.Validation] = requested;
        }

        var validation = CreateSemiHybridLineage(
            fixture,
            userKey,
            sessionId);

        SetupSemiHybridLineage(fixture, validation);

        fixture.SnapshotFactory
            .Setup(x => x.CreateAsync(
                validation,
                fixture.CancellationToken))
            .ReturnsAsync(
                CreateAuthoritativeSnapshot(fixture, userKey));

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        var ok = Assert.IsType<Ok<AuthValidationResult>>(result);

        Assert.NotNull(ok.Value);

        Assert.Equal(
            UAuthValidationRequirement.HubValidated,
            ok.Value.Validation);

        fixture.LineageValidator.Verify(
            x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionCredentialPurpose.MetadataOnly,
                fixture.CancellationToken),
            Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_EndpointRequirement_CannotBeDowngraded()
    {
        var fixture = CreateSemiHybridFixture(
            out var userKey,
            out var sessionId);

        fixture.HttpContext.SetEndpoint(
            new Endpoint(
                _ => Task.CompletedTask,
                new EndpointMetadataCollection(
                    UAuthEndpointClassification.Get(
                        UAuthEndpoint.Validate)),
                "Validate"));

        fixture.Flow.Options.Validation.Endpoints[
            UAuthEndpoint.Validate] =
                UAuthValidationRequirement.HubValidated;

        fixture.HttpContext.Request.Headers[
            UAuthConstants.Headers.Validation] =
                "Standard";

        var validation = CreateSemiHybridLineage(
            fixture,
            userKey,
            sessionId);

        SetupSemiHybridLineage(fixture, validation);

        fixture.SnapshotFactory
            .Setup(x => x.CreateAsync(
                validation,
                fixture.CancellationToken))
            .ReturnsAsync(
                CreateAuthoritativeSnapshot(fixture, userKey));

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        var ok = Assert.IsType<Ok<AuthValidationResult>>(result);

        Assert.NotNull(ok.Value);

        Assert.Equal(
            UAuthValidationRequirement.HubValidated,
            ok.Value.Validation);

        fixture.LineageValidator.Verify(
            x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionCredentialPurpose.MetadataOnly,
                fixture.CancellationToken),
            Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_StandardRequestedButHubRequired_RevokedSession_ShouldFail()
    {
        var fixture = CreateSemiHybridFixture(out _, out _);

        fixture.Flow.Options.Validation.Default =
            UAuthValidationRequirement.HubValidated;

        fixture.HttpContext.Request.Headers[
            UAuthConstants.Headers.Validation] =
                "Standard";

        SetupSemiHybridLineage(
            fixture,
            SessionValidationResult.Invalid(
                SessionState.Revoked));

        var result = await fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            fixture.CancellationToken);

        var ok = Assert.IsType<Ok<AuthValidationResult>>(result);

        Assert.NotNull(ok.Value);
        Assert.Equal(SessionState.Revoked, ok.Value.State);
        Assert.False(ok.Value.IsValid);
        Assert.Null(ok.Value.Snapshot);

        fixture.SnapshotFactory.VerifyNoOtherCalls();
    }

    // =====================================================================
    // Helpers
    // =====================================================================

    private static Fixture CreateFixture(UAuthMode mode = UAuthMode.PureOpaque)
    {
        var flow = AuthFlowTestFactory.New(mode: mode);

        var authContext = new Mock<IAuthFlowContextAccessor>(MockBehavior.Strict);
        var credentialResolver = new Mock<ITransportCredentialResolver>(MockBehavior.Strict);
        var sessionValidator = new Mock<ISessionValidator>(MockBehavior.Strict);
        var snapshotFactory = new Mock<IAuthStateSnapshotFactory>(MockBehavior.Strict);
        var lineageValidator = new Mock<ISessionLineageValidator>(MockBehavior.Strict);
        var clock = new Mock<IClock>(MockBehavior.Strict);

        authContext
            .SetupGet(x => x.Current)
            .Returns(flow);

        clock
            .SetupGet(x => x.UtcNow)
            .Returns(Now);

        var authorityValidator = new SemiHybridAuthorityValidator(
            lineageValidator.Object,
            clock.Object);

        var httpContext = new DefaultHttpContext();

        httpContext.Items[UAuthConstants.HttpItems.TenantContextKey] =
            UAuthTenantContext.Resolved(flow.Tenant);

        var cancellationToken = new CancellationTokenSource().Token;

        var sut = new ValidateEndpointHandler(
            authContext.Object,
            credentialResolver.Object,
            sessionValidator.Object,
            authorityValidator,
            snapshotFactory.Object,
            clock.Object);

        return new Fixture(
            sut,
            flow,
            credentialResolver,
            sessionValidator,
            lineageValidator,
            snapshotFactory,
            httpContext,
            cancellationToken);
    }

    private static Fixture CreatePureJwtFixture(AuthenticateResult authenticationResult)
    {
        return CreateJwtFixture(UAuthMode.PureJwt, authenticationResult);
    }

    private static Fixture CreateJwtFixture(UAuthMode mode, AuthenticateResult authenticationResult)
    {
        var fixture = CreateFixture(mode);

        var authentication = new Mock<IAuthenticationService>(MockBehavior.Strict);

        authentication
            .Setup(x => x.AuthenticateAsync(fixture.HttpContext, UAuthConstants.SchemeDefaults.GlobalScheme))
            .ReturnsAsync(authenticationResult);

        fixture.HttpContext.RequestServices = new ServiceCollection().AddSingleton(authentication.Object).BuildServiceProvider();

        return fixture;
    }

    private static Fixture CreateSemiHybridFixture(out UserKey userKey, out AuthSessionId sessionId)
    {
        userKey = UserKey.New();
        sessionId = TestIds.Session("semi-hybrid-validation");
        var deviceId = TestDevice.Default().DeviceId!.Value;

        var principal = new ClaimsPrincipal(
            new ClaimsIdentity(
                new[]
                {
                new Claim(
                    ClaimTypes.NameIdentifier,
                    userKey.Value),

                new Claim(
                    "sid",
                    sessionId.Value),

                new Claim(
                    "device_id",
                    deviceId.Value),

                new Claim(
                    "uauth:permission",
                    "users.read")
                },
                UAuthConstants.SchemeDefaults.GlobalScheme));

        return CreateJwtFixture(UAuthMode.SemiHybrid, JwtSuccess(principal));
    }

    private static SessionValidationResult CreateSemiHybridLineage(
        Fixture fixture,
        UserKey userKey,
        AuthSessionId sessionId)
    {
        return SessionValidationResult.Active(
            tenant: fixture.Flow.Tenant,
            userKey: userKey,
            sessionId: sessionId,
            chainId: SessionChainId.New(),
            rootId: SessionRootId.New(),
            claims: ClaimsSnapshot.Empty,
            authenticatedAt: Now,
            boundDeviceId: fixture.Flow.Device.DeviceId);
    }

    private static void SetupSemiHybridLineage(
        Fixture fixture,
        SessionValidationResult validation)
    {
        fixture.LineageValidator
            .Setup(x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionCredentialPurpose.MetadataOnly,
                fixture.CancellationToken))
            .ReturnsAsync(validation);
    }

    private static AuthStateSnapshot CreateAuthoritativeSnapshot(
        Fixture fixture,
        UserKey userKey)
    {
        return new AuthStateSnapshot
        {
            Identity = new AuthIdentitySnapshot
            {
                UserKey = userKey,
                Tenant = fixture.Flow.Tenant,
                AuthenticatedAt = Now,
                SessionState = SessionState.Active,
                UserStatus = UserStatus.Active
            },
            Claims = ClaimsSnapshot.Empty
        };
    }

    private static AuthenticateResult JwtSuccess(ClaimsPrincipal principal)
    {
        return AuthenticateResult.Success(new AuthenticationTicket(principal, UAuthConstants.SchemeDefaults.GlobalScheme));
    }

    private static void SetupSessionCredential(Fixture fixture, AuthSessionId sessionId)
    {
        fixture.CredentialResolver
            .Setup(x => x.ResolveAsync(
                fixture.HttpContext,
                fixture.Flow.EffectiveMode,
                fixture.Flow.Response))
            .ReturnsAsync(new TransportCredential
            {
                Kind = TransportCredentialKind.Session,
                Value = sessionId.Value,
                TenantId = fixture.Flow.Tenant.Value,
                Device = TestDevice.DefaultDeviceInfo()
            });
    }

    private static SessionValidationResult CreateActiveValidation(TenantKey tenant, AuthSessionId sessionId)
    {
        return SessionValidationResult.Active(
            tenant: tenant,
            userKey: UserKey.New(),
            sessionId: sessionId,
            chainId: SessionChainId.New(),
            rootId: SessionRootId.New(),
            claims: ClaimsSnapshot.Empty,
            authenticatedAt: Now);
    }

    private static AuthStateSnapshot CreateSnapshot(TenantKey tenant, UserKey userKey)
    {
        return new AuthStateSnapshot
        {
            Identity = new AuthIdentitySnapshot
            {
                UserKey = userKey,
                Tenant = tenant,
                AuthenticatedAt = Now,
                SessionState = SessionState.Active,
                UserStatus = UserStatus.Unknown
            },
            Claims = ClaimsSnapshot.Empty
        };
    }

    private sealed record Fixture(
        ValidateEndpointHandler Sut,
        AuthFlowContext Flow,
        Mock<ITransportCredentialResolver> CredentialResolver,
        Mock<ISessionValidator> SessionValidator,
        Mock<ISessionLineageValidator> LineageValidator,
        Mock<IAuthStateSnapshotFactory> SnapshotFactory,
        DefaultHttpContext HttpContext,
        CancellationToken CancellationToken);
}
