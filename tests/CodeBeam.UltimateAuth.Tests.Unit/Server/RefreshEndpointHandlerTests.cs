using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Contracts;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Endpoints;
using CodeBeam.UltimateAuth.Server.Flows;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Services;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using Moq;
using System.Security.Claims;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class RefreshEndpointHandlerTests
{
    [Fact]
    public async Task RefreshAsync_WithoutFlow_ReturnsBadRequest()
    {
        var test = new Fixture(UAuthMode.PureJwt);

        test.AuthContext
            .SetupGet(x => x.Current)
            .Returns((AuthFlowContext)null!);

        var result = await test.ExecuteAsync();

        AssertStatus(result, 400);
        test.AssertNoRefresh();
        test.JwtValidator.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("Bearer")]
    [InlineData("Basic credentials")]
    [InlineData("Invalid Header Value")]
    public async Task RefreshAsync_InvalidAuthorizationHeader_RejectsBeforeRefresh(
        string authorization)
    {
        var test = new Fixture(UAuthMode.PureJwt);

        test.Http.Request.Headers["Authorization"] =
            authorization;

        var result = await test.ExecuteAsync();

        AssertStatus(result, 401);
        test.AssertNoRefresh();
        test.JwtValidator.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RefreshAsync_MultipleAuthorizationValues_RejectsBeforeRefresh()
    {
        var test = new Fixture(UAuthMode.PureJwt);

        test.Http.Request.Headers["Authorization"] =
            new StringValues(
            [
                "Bearer first-token",
                "Bearer second-token"
            ]);

        var result = await test.ExecuteAsync();

        AssertStatus(result, 401);
        test.AssertNoRefresh();
        test.JwtValidator.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(UAuthMode.PureJwt)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task RefreshAsync_InvalidJwtProof_RejectsBeforeRefresh(
        UAuthMode mode)
    {
        var test = new Fixture(mode);

        test.SetProof(null);

        var result = await test.ExecuteAsync();

        AssertStatus(result, 401);
        test.AssertNoRefresh();

        test.JwtValidator.Verify(x =>
            x.ValidateForRefreshContinuityAsync(
                Fixture.ProofToken,
                test.Flow.Tenant,
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Theory]
    [InlineData("tenant")]
    [InlineData("subject")]
    [InlineData("missing-device")]
    [InlineData("duplicate-device")]
    [InlineData("invalid-device")]
    [InlineData("different-device")]
    [InlineData("unexpected-session")]
    public async Task RefreshAsync_PureJwtInvalidIdentityBinding_RejectsBeforeRefresh(
        string failure)
    {
        var test = new Fixture(UAuthMode.PureJwt);
        var identity = test.CreateIdentity();

        identity = failure switch
        {
            "tenant" => identity with
            {
                TenantId = "another-tenant"
            },
            "subject" => identity with
            {
                Subject = ""
            },
            "missing-device" => identity with
            {
                Claims = []
            },
            "duplicate-device" => identity with
            {
                Claims =
                [
                    new Claim("device_id", test.DeviceValue),
                    new Claim("device_id", test.DeviceValue)
                ]
            },
            "invalid-device" => identity with
            {
                Claims =
                [
                    new Claim("device_id", "short")
                ]
            },
            "different-device" => identity with
            {
                Claims =
                [
                    new Claim(
                        "device_id",
                        TestDevice.Alternative()
                            .DeviceId!.Value.Value)
                ]
            },
            "unexpected-session" => identity with
            {
                Claims =
                [
                    new Claim("device_id", test.DeviceValue),
                    new Claim("sid", test.SessionId.Value)
                ]
            },
            _ => throw new ArgumentOutOfRangeException(
                nameof(failure))
        };

        test.SetProof(identity);

        var result = await test.ExecuteAsync();

        AssertStatus(result, 401);
        test.AssertNoRefresh();
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("duplicate")]
    [InlineData("invalid")]
    public async Task RefreshAsync_SemiHybridInvalidSessionBinding_RejectsBeforeRefresh(
        string failure)
    {
        var test = new Fixture(UAuthMode.SemiHybrid);

        var claims = new List<Claim>
        {
            new("device_id", test.DeviceValue)
        };

        switch (failure)
        {
            case "missing":
                break;

            case "duplicate":
                claims.Add(new Claim(
                    "sid", test.SessionId.Value));

                claims.Add(new Claim(
                    "sid", test.SessionId.Value));
                break;

            case "invalid":
                claims.Add(new Claim("sid", "short"));
                break;

            default:
                throw new ArgumentOutOfRangeException(
                    nameof(failure));
        }

        test.SetProof(test.CreateIdentity() with
        {
            Claims = claims
        });

        var result = await test.ExecuteAsync();

        AssertStatus(result, 401);
        test.AssertNoRefresh();
    }

    [Theory]
    [InlineData(UAuthMode.PureJwt)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task RefreshAsync_ValidProof_ForwardsExpectedIdentity(
        UAuthMode mode)
    {
        var test = new Fixture(mode);

        test.SetProof(test.CreateIdentity());
        test.SetSuccessfulRefresh();

        var result = await test.ExecuteAsync();

        AssertStatus(result, 204);

        test.CapturedRequest.Should().NotBeNull();

        var binding = test.CapturedRequest!.ExpectedIdentity;

        binding.Should().NotBeNull();
        binding!.Tenant.Should().Be(test.Flow.Tenant);
        binding.UserKey.Should().Be(test.User);
        binding.DeviceId.Should().Be(test.Flow.Device.DeviceId);

        binding.SessionId.Should().Be(
            mode == UAuthMode.SemiHybrid
                ? test.SessionId
                : (AuthSessionId?)null);

        test.CapturedRequest.RefreshToken
            .Should().Be(Fixture.RefreshTokenValue);

        test.CapturedRequest.Device
            .Should().BeSameAs(test.Flow.Device);
    }

    [Fact]
    public async Task RefreshAsync_BearerSchemeIsCaseInsensitive_AcceptsProof()
    {
        var test = new Fixture(UAuthMode.PureJwt);

        test.SetProof(test.CreateIdentity());

        test.Http.Request.Headers["Authorization"] =
            $"bEaReR {Fixture.ProofToken}";

        test.SetSuccessfulRefresh();

        AssertStatus(await test.ExecuteAsync(), 204);

        test.CapturedRequest!.ExpectedIdentity
            .Should().NotBeNull();
    }

    [Theory]
    [InlineData(UAuthMode.PureJwt)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task RefreshAsync_ExpiredValidatedProof_ForwardsExpectedIdentity(
        UAuthMode mode)
    {
        var test = new Fixture(mode);

        test.SetProof(test.CreateIdentity() with
        {
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-10)
        });

        test.SetSuccessfulRefresh();

        AssertStatus(await test.ExecuteAsync(), 204);

        test.CapturedRequest!.ExpectedIdentity
            .Should().NotBeNull();
    }

    [Theory]
    [InlineData(UAuthMode.PureJwt)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task RefreshAsync_WithoutProof_PreservesRecoveryFlow(
        UAuthMode mode)
    {
        var test = new Fixture(mode);

        test.SetSuccessfulRefresh();

        var result = await test.ExecuteAsync();

        AssertStatus(result, 204);

        test.CapturedRequest.Should().NotBeNull();
        test.CapturedRequest!.ExpectedIdentity.Should().BeNull();

        test.JwtValidator.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task RefreshAsync_SessionBasedMode_DoesNotValidateJwtProof(
        UAuthMode mode)
    {
        var test = new Fixture(mode);

        test.Http.Request.Headers["Authorization"] =
            "Bearer session-surrogate";

        test.SetSuccessfulRefresh();

        AssertStatus(await test.ExecuteAsync(), 204);

        test.CapturedRequest!.ExpectedIdentity.Should().BeNull();
        test.JwtValidator.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(UAuthMode.PureJwt)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task RefreshAsync_NonCookieRefreshTransport_DoesNotInterpretRefreshTokenAsProof(
        UAuthMode mode)
    {
        var test = new Fixture(
            mode,
            SurrogateTransport.Header);

        test.Http.Request.Headers["Authorization"] =
            "Bearer refresh-token";

        test.SetSuccessfulRefresh();

        AssertStatus(await test.ExecuteAsync(), 204);

        test.CapturedRequest!.ExpectedIdentity.Should().BeNull();
        test.JwtValidator.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(UAuthMode.PureJwt)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task RefreshAsync_RefreshRejected_DoesNotWriteSurrogates(
        UAuthMode mode)
    {
        var test = new Fixture(mode);

        test.SetProof(test.CreateIdentity());

        test.SetRefreshResult(
            RefreshFlowResult.ReauthRequired());

        var result = await test.ExecuteAsync();

        AssertStatus(result, 401);

        test.CapturedRequest!.ExpectedIdentity
            .Should().NotBeNull();

        test.CredentialWriter.VerifyNoOtherCalls();
        test.RefreshWriter.VerifyNoOtherCalls();
        test.RefreshPolicy.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RefreshAsync_Success_WritesAccessAndOptionalRefreshToken(
        bool writeRefreshToken)
    {
        var test = new Fixture(UAuthMode.PureJwt);

        test.SetProof(test.CreateIdentity());

        var accessToken = new AccessToken
        {
            Token = "new-access-token",
            Format = TokenFormat.Jwt,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10)
        };

        var refreshToken = new RefreshTokenInfo
        {
            Token = "new-refresh-token",
            ExpiresAt = DateTimeOffset.UtcNow.AddDays(7)
        };

        test.SetRefreshResult(
            RefreshFlowResult.Success(
                RefreshOutcome.Rotated,
                accessToken: accessToken,
                refreshToken: refreshToken));

        test.RefreshPolicy
            .Setup(x => x.SelectPrimary(
                test.Flow,
                It.IsAny<RefreshFlowRequest>(),
                It.IsAny<RefreshFlowResult>()))
            .Returns(SurrogateKind.AccessToken);

        test.RefreshPolicy
            .Setup(x => x.WriteRefreshToken(test.Flow))
            .Returns(writeRefreshToken);

        AssertStatus(await test.ExecuteAsync(), 204);

        test.CredentialWriter.Verify(x => x.Write(
            test.Http,
            SurrogateKind.AccessToken,
            accessToken),
            Times.Once);

        test.CredentialWriter.Verify(x => x.Write(
            test.Http,
            SurrogateKind.RefreshToken,
            refreshToken),
            writeRefreshToken
                ? Times.Once()
                : Times.Never());

        test.CredentialWriter.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RefreshAsync_SessionPrimary_WritesSessionId()
    {
        var test = new Fixture(UAuthMode.Hybrid);

        test.SetRefreshResult(
            RefreshFlowResult.Success(
                RefreshOutcome.Rotated,
                sessionId: test.SessionId));

        test.RefreshPolicy
            .Setup(x => x.SelectPrimary(
                test.Flow,
                It.IsAny<RefreshFlowRequest>(),
                It.IsAny<RefreshFlowResult>()))
            .Returns(SurrogateKind.SessionId);

        AssertStatus(await test.ExecuteAsync(), 204);

        test.CredentialWriter.Verify(x => x.Write(
            test.Http,
            SurrogateKind.SessionId,
            test.SessionId),
            Times.Once);

        test.CredentialWriter.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(SurrogateKind.SessionId)]
    [InlineData(SurrogateKind.AccessToken)]
    public async Task RefreshAsync_NoReplacementSurrogate_DoesNotWrite(
        SurrogateKind primary)
    {
        var test = new Fixture(UAuthMode.Hybrid);

        test.SetSuccessfulRefresh();

        test.RefreshPolicy
            .Setup(x => x.SelectPrimary(
                test.Flow,
                It.IsAny<RefreshFlowRequest>(),
                It.IsAny<RefreshFlowResult>()))
            .Returns(primary);

        test.RefreshPolicy
            .Setup(x => x.WriteRefreshToken(test.Flow))
            .Returns(true);

        AssertStatus(await test.ExecuteAsync(), 204);

        test.CredentialWriter.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RefreshAsync_RefreshDetails_RespectsDiagnosticsConfiguration(
        bool enabled)
    {
        var test = new Fixture(UAuthMode.PureJwt);

        test.Flow.Options.Diagnostics.EnableRefreshDetails =
            enabled;

        test.SetSuccessfulRefresh();

        AssertStatus(await test.ExecuteAsync(), 204);

        test.RefreshWriter.Verify(x => x.Write(
            test.Http,
            RefreshOutcome.NoOp),
            enabled
                ? Times.Once()
                : Times.Never());
    }

    private static void AssertStatus(
        IResult result,
        int expected)
    {
        result.Should()
            .BeAssignableTo<IStatusCodeHttpResult>();

        ((IStatusCodeHttpResult)result)
            .StatusCode.Should().Be(expected);
    }

    private sealed class Fixture
    {
        public const string ProofToken = "access-jwt-proof";
        public const string RefreshTokenValue = "refresh-cookie";

        public DefaultHttpContext Http { get; } = new();

        public UserKey User { get; } = UserKey.New();

        public AuthSessionId SessionId { get; } =
            TestIds.Session("refresh-endpoint-session");

        public AuthFlowContext Flow { get; }

        public string DeviceValue =>
            Flow.Device.DeviceId!.Value.Value;

        public RefreshFlowRequest? CapturedRequest
        {
            get;
            private set;
        }

        public Mock<IAuthFlowContextAccessor> AuthContext { get; }
            = new();

        public Mock<IRefreshFlowService> RefreshFlow { get; }
            = new(MockBehavior.Strict);

        public Mock<ISurrogateResponseWriter> CredentialWriter { get; }
            = new();

        public Mock<IRefreshResponseWriter> RefreshWriter { get; }
            = new();

        public Mock<IRefreshTokenResolver> RefreshTokenResolver { get; }
            = new();

        public Mock<IRefreshResponsePolicy> RefreshPolicy { get; }
            = new();

        public Mock<IUAuthJwtValidator> JwtValidator { get; }
            = new(MockBehavior.Strict);

        public Fixture(
            UAuthMode mode,
            SurrogateTransport transport =
                SurrogateTransport.Cookie)
        {
            var options = TestServerOptions.Default();

            options.Token.IssueRefreshToken = true;
            options.Diagnostics.EnableRefreshDetails = false;

            Flow = new AuthFlowContext(
                flowType: AuthFlowType.RefreshSession,
                applicationProfile: UAuthApplicationProfile.Api,
                effectiveMode: mode,
                device: TestDevice.Default(),
                tenantKey: TenantKey.Single,
                isAuthenticated: false,
                userKey: null,
                session: null,
                options: options,
                response: new EffectiveAuthResponse(
                    sessionIdTransport:
                        EffectiveSurrogateTransport.Disabled(
                            SurrogateKind.SessionId),
                    accessTokenTransport:
                        EffectiveSurrogateTransport.Disabled(
                            SurrogateKind.AccessToken),
                    refreshTokenTransport:
                        new EffectiveSurrogateTransport(
                            SurrogateKind.RefreshToken,
                            TokenFormat.Opaque,
                            transport,
                            name: "__uauth_rt"),
                    redirect: EffectiveRedirectResponse.Disabled),
                returnUrlInfo: ReturnUrlInfo.None());

            AuthContext
                .SetupGet(x => x.Current)
                .Returns(Flow);

            RefreshTokenResolver
                .Setup(x => x.Resolve(Http))
                .Returns(RefreshTokenValue);

            RefreshPolicy
                .Setup(x => x.SelectPrimary(
                    Flow,
                    It.IsAny<RefreshFlowRequest>(),
                    It.IsAny<RefreshFlowResult>()))
                .Returns(SurrogateKind.AccessToken);

            RefreshPolicy
                .Setup(x => x.WriteRefreshToken(Flow))
                .Returns(false);
        }

        public ValidatedJwtIdentity CreateIdentity()
        {
            var claims = new List<Claim>
            {
                new("device_id", DeviceValue)
            };

            if (Flow.EffectiveMode == UAuthMode.SemiHybrid)
            {
                claims.Add(new Claim(
                    "sid", SessionId.Value));
            }

            return new ValidatedJwtIdentity
            {
                Subject = User.Value,
                TenantId = Flow.Tenant.Value,
                Issuer = "ultimateauth-test",
                Audience = "ultimateauth-client",
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10),
                Claims = claims
            };
        }

        public void SetProof(ValidatedJwtIdentity? identity)
        {
            Http.Request.Headers["Authorization"] =
                $"Bearer {ProofToken}";

            JwtValidator
                .Setup(x => x.ValidateForRefreshContinuityAsync(
                    ProofToken,
                    Flow.Tenant,
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(identity);
        }

        public void SetSuccessfulRefresh()
        {
            SetRefreshResult(
                RefreshFlowResult.Success(
                    RefreshOutcome.NoOp));
        }

        public void SetRefreshResult(RefreshFlowResult result)
        {
            RefreshFlow
                .Setup(x => x.RefreshAsync(
                    Flow,
                    It.IsAny<RefreshFlowRequest>(),
                    It.IsAny<CancellationToken>()))
                .Callback<
                    AuthFlowContext,
                    RefreshFlowRequest,
                    CancellationToken>(
                    (_, request, _) =>
                        CapturedRequest = request)
                .ReturnsAsync(result);
        }

        public Task<IResult> ExecuteAsync()
        {
            Http.RequestAborted =
                TestContext.Current.CancellationToken;

            var handler = new RefreshEndpointHandler(
                AuthContext.Object,
                RefreshFlow.Object,
                CredentialWriter.Object,
                RefreshWriter.Object,
                RefreshTokenResolver.Object,
                RefreshPolicy.Object,
                JwtValidator.Object);

            return handler.RefreshAsync(Http);
        }

        public void AssertNoRefresh()
        {
            CapturedRequest.Should().BeNull();

            RefreshFlow.VerifyNoOtherCalls();
            RefreshTokenResolver.VerifyNoOtherCalls();
            CredentialWriter.VerifyNoOtherCalls();
            RefreshWriter.VerifyNoOtherCalls();
            RefreshPolicy.VerifyNoOtherCalls();
        }
    }
}
