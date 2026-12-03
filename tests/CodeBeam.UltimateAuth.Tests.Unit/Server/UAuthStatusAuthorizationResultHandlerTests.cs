using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Runtime;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Authorization;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.ResourceApi;
using CodeBeam.UltimateAuth.Server.Runtime;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using System.Net;
using System.Security.Claims;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class UAuthStatusAuthorizationResultHandlerTests
{
    private const string Scheme = UAuthConstants.SchemeDefaults.GlobalScheme;

    private static readonly TenantKey Tenant =
        TenantKey.FromExternal("tenant-a");

    private static readonly UserKey User = UserKey.New();

    private static readonly AuthSessionId Session =
        TestIds.Session("authorization-session");

    private static readonly SessionChainId Chain =
        SessionChainId.New();

    private static readonly SessionRootId Root =
        SessionRootId.New();

    private static readonly DeviceId Device =
        TestDevice.Default().DeviceId!.Value;

    private static readonly DateTimeOffset Now =
        new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    private const UAuthApplicationProfile Profile =
        UAuthApplicationProfile.BlazorWasm;

    private static ClaimsPrincipal CreatePrincipal(
        string? subject,
        string? scheme = Scheme)
    {
        var claims = new List<Claim>
        {
            new("sid", Session.Value),
            new("device_id", Device.Value)
        };

        if (subject is not null)
        {
            claims.Add(new Claim(
                ClaimTypes.NameIdentifier,
                subject));
        }

        return new ClaimsPrincipal(
            new ClaimsIdentity(claims, scheme));
    }

    private static UserRuntimeRecord CreateActiveUser()
    {
        return new UserRuntimeRecord
        {
            UserKey = User,
            Exists = true,
            IsActive = true,
            CanAuthenticate = true,
            IsDeleted = false
        };
    }

    private static SessionValidationResult CreateActiveLineage(
        UserStatus status = UserStatus.Active,
        TenantKey? tenant = null,
        UserKey? user = null)
    {
        return SessionValidationResult.Active(
            tenant: tenant ?? Tenant,
            userKey: user ?? User,
            sessionId: Session,
            chainId: Chain,
            rootId: Root,
            claims: ClaimsSnapshot.Empty,
            authenticatedAt: Now,
            boundDeviceId: Device,
            userStatus: status);
    }

    private static AuthValidationResult CreateHubResponse(
        UserStatus status = UserStatus.Active)
    {
        return new AuthValidationResult
        {
            State = SessionState.Active,
            Validation = UAuthValidationRequirement.HubValidated,
            ChainId = Chain,
            RootId = Root,
            BoundDeviceId = Device,

            Snapshot = new AuthStateSnapshot
            {
                Identity = new AuthIdentitySnapshot
                {
                    UserKey = User,
                    Tenant = Tenant,
                    AuthenticatedAt = Now,
                    SessionState = SessionState.Active,
                    UserStatus = status
                },

                Claims = ClaimsSnapshot.Empty
            }
        };
    }

    private sealed class Fixture : IDisposable
    {
        public DefaultHttpContext Context { get; } = new();

        public Mock<IAuthenticationService> Authentication { get; }
            = new(MockBehavior.Strict);

        public Mock<IAuthenticationSchemeProvider> Schemes { get; }
            = new(MockBehavior.Strict);

        public Mock<IUserRuntimeStateProvider> Users { get; }
            = new(MockBehavior.Strict);

        public Mock<ISessionLineageValidator> Lineage { get; }
            = new(MockBehavior.Strict);

        public Mock<IApplicationProfileReader> ProfileReader { get; }
            = new(MockBehavior.Strict);

        public Mock<IEffectiveServerOptionsProvider> OptionsProvider { get; }
            = new(MockBehavior.Strict);

        public Mock<IDeviceResolver> DeviceResolver { get; }
            = new(MockBehavior.Strict);

        public Mock<IDeviceContextFactory> DeviceContextFactory { get; }
            = new(MockBehavior.Strict);

        public Mock<ITransportCredentialResolver> Credentials { get; }
            = new(MockBehavior.Strict);

        public Mock<IClock> Clock { get; }
            = new(MockBehavior.Strict);

        public UAuthServerOptions ServerOptions { get; } = new();

        public UAuthResourceApiOptions ResourceOptions { get; } = new();

        public RecordingHttpHandler HubHandler { get; } = new();

        public int NextCalls { get; private set; }

        public CancellationToken CancellationToken { get; }
            = TestContext.Current.CancellationToken;

        private readonly HttpClient _client;
        private readonly ServiceProvider _services;

        private readonly UAuthStatusAuthorizationResultHandler _sut =
            new();

        public Fixture(
            UAuthMode mode,
            bool resource = false)
        {
            Context.User = CreatePrincipal(User.Value);
            Context.RequestAborted = CancellationToken;

            Context.Items[
                UAuthConstants.HttpItems.TenantContextKey] =
                    UAuthTenantContext.Resolved(Tenant);

            ServerOptions.AuthMode = mode;

            ServerOptions.Session.DeviceMismatchBehavior =
                DeviceMismatchBehavior.Reject;

            ResourceOptions.Auth.Mode = mode;

            ResourceOptions.Auth.Device.MismatchBehavior =
                DeviceMismatchBehavior.Reject;

            var effective = new EffectiveUAuthServerOptions
            {
                Mode = mode,
                Options = ServerOptions
            };

            ProfileReader
                .Setup(x => x.ReadAsync(Context))
                .ReturnsAsync(Profile);

            OptionsProvider
                .Setup(x => x.GetEffective(Context, Profile))
                .Returns(effective);

            var deviceInfo = new DeviceInfo
            {
                DeviceId = Device
            };

            DeviceResolver
                .Setup(x => x.ResolveAsync(Context))
                .ReturnsAsync(deviceInfo);

            DeviceContextFactory
                .Setup(x => x.Create(deviceInfo))
                .Returns(TestDevice.Default());

            Clock
                .SetupGet(x => x.UtcNow)
                .Returns(Now);

            Authentication
                .Setup(x => x.ForbidAsync(
                    Context,
                    It.IsAny<string?>(),
                    It.IsAny<AuthenticationProperties?>()))
                .Callback<HttpContext, string?, AuthenticationProperties?>(
                    (context, _, _) =>
                    {
                        context.Response.StatusCode =
                            StatusCodes.Status403Forbidden;
                    })
                .Returns(Task.CompletedTask);

            Authentication
                .Setup(x => x.ChallengeAsync(
                    Context,
                    It.IsAny<string?>(),
                    It.IsAny<AuthenticationProperties?>()))
                .Callback<HttpContext, string?, AuthenticationProperties?>(
                    (context, _, _) =>
                    {
                        context.Response.StatusCode =
                            StatusCodes.Status401Unauthorized;
                    })
                .Returns(Task.CompletedTask);

            Credentials
                .Setup(x => x.ResolveAsync(
                    Context,
                    UAuthMode.SemiHybrid,
                    It.IsAny<EffectiveAuthResponse>()))
                .ReturnsAsync(new TransportCredential
                {
                    Kind = TransportCredentialKind.AccessToken,
                    Value = "test-access-token",
                    TenantId = Tenant.Value,
                    Device = deviceInfo
                });

            _client = new HttpClient(HubHandler)
            {
                BaseAddress = new Uri("https://uauth.test")
            };

            var resourceOptions = Options.Create(ResourceOptions);

            var modeResolver =
                new Mock<IEffectiveAuthModeResolver>(
                    MockBehavior.Strict);

            var modeProvider = new ResourceApiAuthModeProvider(
                resourceOptions,
                modeResolver.Object);

            IUAuthRuntimeMarker runtime = resource
                ? new ResourceRuntimeMarker()
                : new ServerRuntimeMarker();

            _services = new ServiceCollection()
                .AddSingleton(runtime)
                .AddSingleton(Authentication.Object)
                .AddSingleton(Schemes.Object)
                .AddSingleton(Users.Object)
                .AddSingleton(ProfileReader.Object)
                .AddSingleton(OptionsProvider.Object)
                .AddSingleton(DeviceResolver.Object)
                .AddSingleton(DeviceContextFactory.Object)
                .AddSingleton(resourceOptions)
                .AddSingleton(modeProvider)
                .AddSingleton(
                    new SemiHybridAuthorityValidator(
                        Lineage.Object,
                        Clock.Object))
                .AddSingleton(
                    new RemoteHubValidationService(
                        _client,
                        Credentials.Object,
                        resourceOptions))
                .BuildServiceProvider();

            Context.RequestServices = _services;
        }

        public void SetEndpoint(
            bool hubValidated = false,
            bool allowInactive = false)
        {
            var metadata = new List<object>();

            if (hubValidated)
            {
                metadata.Add(new UAuthHubValidatedAttribute());
            }

            if (allowInactive)
            {
                metadata.Add(new UAuthAllowInactiveAttribute());
            }

            Context.SetEndpoint(new Endpoint(
                _ => Task.CompletedTask,
                new EndpointMetadataCollection(metadata),
                "Test endpoint"));
        }

        public void SetupUser(UserRuntimeRecord? user)
        {
            Users
                .Setup(x => x.GetAsync(
                    Tenant,
                    User,
                    CancellationToken))
                .ReturnsAsync(user);
        }

        public void SetupLineage(SessionValidationResult result)
        {
            Lineage
                .Setup(x => x.ValidateAsync(
                    It.IsAny<SessionValidationContext>(),
                    SessionCredentialPurpose.MetadataOnly,
                    CancellationToken))
                .ReturnsAsync(result);
        }

        public void SetTrustedValidation(
            SessionValidationResult result)
        {
            Context.Items[
                UAuthConstants.HttpItems.SessionValidationResult] =
                    result;
        }

        public void SetHubResponse(AuthValidationResult response)
        {
            HubHandler.Response = response;
        }

        public Task ExecuteAsync(
            PolicyAuthorizationResult? result = null,
            AuthorizationPolicy? policy = null)
        {
            policy ??= new AuthorizationPolicyBuilder(Scheme)
                .RequireAuthenticatedUser()
                .Build();

            return _sut.HandleAsync(
                context =>
                {
                    NextCalls++;

                    context.Response.StatusCode =
                        StatusCodes.Status200OK;

                    return Task.CompletedTask;
                },
                Context,
                policy,
                result ?? PolicyAuthorizationResult.Success());
        }

        public void AssertAllowed()
        {
            Assert.Equal(1, NextCalls);

            Assert.Equal(
                StatusCodes.Status200OK,
                Context.Response.StatusCode);

            Authentication.Verify(x => x.ForbidAsync(
                Context,
                It.IsAny<string?>(),
                It.IsAny<AuthenticationProperties?>()),
                Times.Never);
        }

        public void AssertForbidden()
        {
            Assert.Equal(0, NextCalls);

            Assert.Equal(
                StatusCodes.Status403Forbidden,
                Context.Response.StatusCode);

            Authentication.Verify(x => x.ForbidAsync(
                Context,
                It.IsAny<string?>(),
                It.IsAny<AuthenticationProperties?>()),
                Times.Once);
        }

        public void VerifyNoAuthorityValidation()
        {
            Lineage.VerifyNoOtherCalls();
            Credentials.VerifyNoOtherCalls();

            Assert.Equal(0, HubHandler.CallCount);
        }

        public void VerifyLocalAuthorityValidation()
        {
            Lineage.Verify(x => x.ValidateAsync(
                It.Is<SessionValidationContext>(context =>
                    context.Tenant == Tenant &&
                    context.SessionId == Session &&
                    context.Device.DeviceId == Device &&
                    context.SessionOptions == ServerOptions.Session &&
                    context.Now == Now),
                SessionCredentialPurpose.MetadataOnly,
                CancellationToken),
                Times.Once);

            Lineage.VerifyNoOtherCalls();

            Assert.Equal(0, HubHandler.CallCount);
        }

        public void Dispose()
        {
            _client.Dispose();
            _services.Dispose();
        }
    }

    private sealed class RecordingHttpHandler : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        public AuthValidationResult Response { get; set; }
            = CreateHubResponse();

        public HttpStatusCode StatusCode { get; set; }
            = HttpStatusCode.OK;

        public string? ValidationRequirement { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            CallCount++;

            ValidationRequirement = request.Headers.TryGetValues(
                UAuthConstants.Headers.Validation,
                out var values)
                    ? values.SingleOrDefault()
                    : null;

            return Task.FromResult(new HttpResponseMessage(StatusCode)
            {
                Content = JsonContent.Create(Response)
            });
        }
    }

    [Theory]
    [InlineData(Scheme, true)]
    [InlineData("OtherScheme", false)]
    public async Task HandleAsync_Challenge_ShouldSetRecoveryHeaderOnlyForUAuth(
    string scheme,
    bool expectedRecoveryHeader)
    {
        using var fixture = new Fixture(UAuthMode.SemiHybrid);

        var policy = new AuthorizationPolicyBuilder(scheme)
            .RequireAuthenticatedUser()
            .Build();

        await fixture.ExecuteAsync(
            PolicyAuthorizationResult.Challenge(),
            policy);

        Assert.Equal(0, fixture.NextCalls);

        Assert.Equal(
            StatusCodes.Status401Unauthorized,
            fixture.Context.Response.StatusCode);

        Assert.Equal(
            expectedRecoveryHeader,
            fixture.Context.Response.Headers.ContainsKey(
                UAuthConstants.Headers.AuthRecovery));

        if (expectedRecoveryHeader)
        {
            Assert.Equal(
                "challenge",
                fixture.Context.Response.Headers[
                    UAuthConstants.Headers.AuthRecovery].ToString());
        }

        fixture.VerifyNoAuthorityValidation();
        fixture.Users.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(Scheme, true)]
    [InlineData("OtherScheme", false)]
    [InlineData(null, false)]
    public async Task HandleAsync_DefaultChallengeScheme_ShouldDetermineRecoveryHeader(string? scheme, bool expectedRecoveryHeader)
    {
        using var fixture = new Fixture(UAuthMode.SemiHybrid);

        fixture.Schemes
            .Setup(x => x.GetDefaultChallengeSchemeAsync())
            .ReturnsAsync(scheme is null
                ? null
                : new AuthenticationScheme(
                    scheme,
                    null,
                    typeof(AuthenticationHandler<AuthenticationSchemeOptions>)));

        var policy = new AuthorizationPolicyBuilder()
            .RequireAuthenticatedUser()
            .Build();

        await fixture.ExecuteAsync(
            PolicyAuthorizationResult.Challenge(),
            policy);

        Assert.Equal(0, fixture.NextCalls);

        Assert.Equal(
            StatusCodes.Status401Unauthorized,
            fixture.Context.Response.StatusCode);

        Assert.Equal(
            expectedRecoveryHeader,
            fixture.Context.Response.Headers.ContainsKey(
                UAuthConstants.Headers.AuthRecovery));

        fixture.VerifyNoAuthorityValidation();
        fixture.Users.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HandleAsync_MultipleChallengeSchemes_ShouldNotSetRecoveryHeader()
    {
        using var fixture = new Fixture(UAuthMode.SemiHybrid);

        var policy = new AuthorizationPolicyBuilder(
            Scheme,
            "OtherScheme")
            .RequireAuthenticatedUser()
            .Build();

        await fixture.ExecuteAsync(
            PolicyAuthorizationResult.Challenge(),
            policy);

        Assert.Equal(0, fixture.NextCalls);

        Assert.False(
            fixture.Context.Response.Headers.ContainsKey(
                UAuthConstants.Headers.AuthRecovery));

        fixture.VerifyNoAuthorityValidation();
    }

    [Fact]
    public async Task HandleAsync_AlreadyForbidden_ShouldNotRunAdditionalValidation()
    {
        using var fixture = new Fixture(UAuthMode.SemiHybrid);

        await fixture.ExecuteAsync(
            PolicyAuthorizationResult.Forbid());

        fixture.AssertForbidden();
        fixture.VerifyNoAuthorityValidation();
        fixture.Users.VerifyNoOtherCalls();

        Assert.False(
            fixture.Context.Response.Headers.ContainsKey(
                UAuthConstants.Headers.AuthRecovery));
    }

    [Theory]
    [InlineData(null, Scheme)]
    [InlineData("", Scheme)]
    [InlineData(" ", Scheme)]
    [InlineData("valid-user", null)]
    [InlineData("valid-user", "OtherScheme")]
    public async Task HandleAsync_InvalidUAuthIdentity_ShouldForbid(string? subject, string? scheme)
    {
        using var fixture = new Fixture(UAuthMode.SemiHybrid);

        fixture.Context.User = CreatePrincipal(subject, scheme);

        await fixture.ExecuteAsync();

        fixture.AssertForbidden();
        fixture.VerifyNoAuthorityValidation();
        fixture.Users.VerifyNoOtherCalls();
        fixture.ProfileReader.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task HandleAsync_PureJwt_Standard_ShouldAllowWithoutServerState(
    bool resource)
    {
        using var fixture = new Fixture(
            UAuthMode.PureJwt,
            resource);

        await fixture.ExecuteAsync();

        fixture.AssertAllowed();
        fixture.VerifyNoAuthorityValidation();
        fixture.Users.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task HandleAsync_PureJwt_HubValidatedEndpoint_ShouldForbid(
        bool resource)
    {
        using var fixture = new Fixture(
            UAuthMode.PureJwt,
            resource);

        fixture.SetEndpoint(hubValidated: true);

        await fixture.ExecuteAsync();

        fixture.AssertForbidden();
        fixture.VerifyNoAuthorityValidation();
        fixture.Users.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HandleAsync_ResourcePureJwt_GlobalHubValidation_ShouldForbid()
    {
        using var fixture = new Fixture(
            UAuthMode.PureJwt,
            resource: true);

        fixture.ResourceOptions.Auth.Validation.Default =
            UAuthValidationRequirement.HubValidated;

        await fixture.ExecuteAsync();

        fixture.AssertForbidden();
        fixture.VerifyNoAuthorityValidation();
        fixture.Users.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HandleAsync_ServerSemiHybrid_Standard_ShouldOnlyValidateUserStatus()
    {
        using var fixture = new Fixture(UAuthMode.SemiHybrid);

        fixture.SetupUser(CreateActiveUser());

        await fixture.ExecuteAsync();

        fixture.AssertAllowed();
        fixture.VerifyNoAuthorityValidation();

        fixture.Users.Verify(x => x.GetAsync(
            Tenant,
            User,
            fixture.CancellationToken),
            Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ServerSemiHybrid_Standard_ShouldNotRequireActiveLineage()
    {
        using var fixture = new Fixture(UAuthMode.SemiHybrid);

        fixture.SetupUser(CreateActiveUser());

        fixture.SetTrustedValidation(
            SessionValidationResult.Invalid(SessionState.Revoked));

        await fixture.ExecuteAsync();

        fixture.AssertAllowed();
        fixture.VerifyNoAuthorityValidation();
    }

    [Fact]
    public async Task HandleAsync_ServerSemiHybrid_HubValidated_ShouldValidateLineageAndUser()
    {
        using var fixture = new Fixture(UAuthMode.SemiHybrid);

        fixture.SetEndpoint(hubValidated: true);

        fixture.SetupLineage(CreateActiveLineage());
        fixture.SetupUser(CreateActiveUser());

        await fixture.ExecuteAsync();

        fixture.AssertAllowed();
        fixture.VerifyLocalAuthorityValidation();

        fixture.Users.Verify(x => x.GetAsync(
            Tenant,
            User,
            fixture.CancellationToken),
            Times.Once);

        fixture.DeviceResolver.Verify(
            x => x.ResolveAsync(fixture.Context),
            Times.Once);
    }

    [Theory]
    [InlineData(SessionState.Revoked)]
    [InlineData(SessionState.Expired)]
    [InlineData(SessionState.NotFound)]
    [InlineData(SessionState.Invalid)]
    [InlineData(SessionState.SecurityMismatch)]
    [InlineData(SessionState.DeviceMismatch)]
    public async Task HandleAsync_ServerSemiHybrid_InvalidLineage_ShouldForbid(
    SessionState state)
    {
        using var fixture = new Fixture(UAuthMode.SemiHybrid);

        fixture.SetEndpoint(hubValidated: true);

        fixture.SetupLineage(
            SessionValidationResult.Invalid(state));

        await fixture.ExecuteAsync();

        fixture.AssertForbidden();
        fixture.VerifyLocalAuthorityValidation();

        fixture.Users.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData("tenant")]
    [InlineData("user")]
    public async Task HandleAsync_ServerSemiHybrid_LineageBindingMismatch_ShouldForbid(string mismatch)
    {
        using var fixture = new Fixture(UAuthMode.SemiHybrid);

        fixture.SetEndpoint(hubValidated: true);

        var validation = mismatch == "tenant"
            ? CreateActiveLineage(
                tenant: TenantKey.FromExternal("tenant-b"))
            : CreateActiveLineage(
                user: UserKey.New());

        fixture.SetupLineage(validation);

        await fixture.ExecuteAsync();

        fixture.AssertForbidden();
        fixture.VerifyLocalAuthorityValidation();

        fixture.Users.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HandleAsync_ServerSemiHybrid_ValidLineageButDeletedUser_ShouldForbid()
    {
        using var fixture = new Fixture(UAuthMode.SemiHybrid);

        fixture.SetEndpoint(hubValidated: true);

        fixture.SetupLineage(CreateActiveLineage());

        fixture.SetupUser(CreateActiveUser() with
        {
            IsDeleted = true
        });

        await fixture.ExecuteAsync();

        fixture.AssertForbidden();
        fixture.VerifyLocalAuthorityValidation();

        fixture.Users.Verify(x => x.GetAsync(
            Tenant,
            User,
            fixture.CancellationToken),
            Times.Once);
    }

    [Fact]
    public async Task HandleAsync_ResourceSemiHybrid_Standard_ShouldAllowWithoutHub()
    {
        using var fixture = new Fixture(
            UAuthMode.SemiHybrid,
            resource: true);

        await fixture.ExecuteAsync();

        fixture.AssertAllowed();
        fixture.VerifyNoAuthorityValidation();

        fixture.Users.VerifyNoOtherCalls();
        fixture.ProfileReader.VerifyNoOtherCalls();
        fixture.OptionsProvider.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HandleAsync_ResourceSemiHybrid_Standard_ShouldIgnoreRevokedLineage()
    {
        using var fixture = new Fixture(
            UAuthMode.SemiHybrid,
            resource: true);

        fixture.SetTrustedValidation(
            SessionValidationResult.Invalid(SessionState.Revoked));

        await fixture.ExecuteAsync();

        fixture.AssertAllowed();
        fixture.VerifyNoAuthorityValidation();
        fixture.Users.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task HandleAsync_ResourceSemiHybrid_HubValidated_ShouldRequireRemoteAuthority(
    bool endpointRequirement,
    bool globalRequirement)
    {
        using var fixture = new Fixture(
            UAuthMode.SemiHybrid,
            resource: true);

        fixture.SetEndpoint(
            hubValidated: endpointRequirement);

        if (globalRequirement)
        {
            fixture.ResourceOptions.Auth.Validation.Default =
                UAuthValidationRequirement.HubValidated;
        }

        fixture.SetHubResponse(CreateHubResponse());

        await fixture.ExecuteAsync();

        fixture.AssertAllowed();

        Assert.Equal(1, fixture.HubHandler.CallCount);

        Assert.Equal(
            nameof(UAuthValidationRequirement.HubValidated),
            fixture.HubHandler.ValidationRequirement);

        var validation = Assert.IsType<SessionValidationResult>(
            fixture.Context.Items[
                UAuthConstants.HttpItems.SessionValidationResult]);

        Assert.True(validation.IsValid);
        Assert.Equal(Tenant, validation.Tenant);
        Assert.Equal(User, validation.UserKey);
        Assert.Equal(Session, validation.SessionId);
        Assert.Equal(UserStatus.Active, validation.UserStatus);

        fixture.Lineage.VerifyNoOtherCalls();
        fixture.Users.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(SessionState.Revoked)]
    [InlineData(SessionState.Expired)]
    [InlineData(SessionState.NotFound)]
    [InlineData(SessionState.Invalid)]
    [InlineData(SessionState.SecurityMismatch)]
    [InlineData(SessionState.DeviceMismatch)]
    public async Task HandleAsync_ResourceSemiHybrid_InvalidHubResult_ShouldForbid(
    SessionState state)
    {
        using var fixture = new Fixture(
            UAuthMode.SemiHybrid,
            resource: true);

        fixture.SetEndpoint(hubValidated: true);

        fixture.SetHubResponse(new AuthValidationResult
        {
            State = state,
            Validation = UAuthValidationRequirement.HubValidated
        });

        await fixture.ExecuteAsync();

        fixture.AssertForbidden();

        Assert.Equal(1, fixture.HubHandler.CallCount);

        fixture.Users.VerifyNoOtherCalls();
        fixture.Lineage.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task HandleAsync_ResourceSemiHybrid_HubUnavailable_ShouldFailClosed(
        HttpStatusCode statusCode)
    {
        using var fixture = new Fixture(
            UAuthMode.SemiHybrid,
            resource: true);

        fixture.SetEndpoint(hubValidated: true);

        fixture.HubHandler.StatusCode = statusCode;

        await fixture.ExecuteAsync();

        fixture.AssertForbidden();

        Assert.Equal(1, fixture.HubHandler.CallCount);

        fixture.Users.VerifyNoOtherCalls();
        fixture.Lineage.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task HandleAsync_ResourceSemiHybrid_StandardHubResponse_ShouldNotSatisfyHubValidation()
    {
        using var fixture = new Fixture(
            UAuthMode.SemiHybrid,
            resource: true);

        fixture.SetEndpoint(hubValidated: true);

        fixture.SetHubResponse(CreateHubResponse() with
        {
            Validation = UAuthValidationRequirement.Standard
        });

        await fixture.ExecuteAsync();

        fixture.AssertForbidden();

        Assert.Equal(1, fixture.HubHandler.CallCount);

        fixture.Users.VerifyNoOtherCalls();
        fixture.Lineage.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData("tenant")]
    [InlineData("user")]
    [InlineData("device")]
    public async Task HandleAsync_ResourceSemiHybrid_HubBindingMismatch_ShouldForbid(
    string mismatch)
    {
        using var fixture = new Fixture(
            UAuthMode.SemiHybrid,
            resource: true);

        fixture.SetEndpoint(hubValidated: true);

        var response = CreateHubResponse();

        var identity = response.Snapshot!.Identity;

        response = mismatch switch
        {
            "tenant" => response with
            {
                Snapshot = response.Snapshot with
                {
                    Identity = identity with
                    {
                        Tenant = TenantKey.FromExternal("tenant-b")
                    }
                }
            },

            "user" => response with
            {
                Snapshot = response.Snapshot with
                {
                    Identity = identity with
                    {
                        UserKey = UserKey.New()
                    }
                }
            },

            "device" => response with
            {
                BoundDeviceId =
                    TestDevice.Alternative().DeviceId!.Value
            },

            _ => throw new ArgumentOutOfRangeException(
                nameof(mismatch))
        };

        fixture.SetHubResponse(response);

        await fixture.ExecuteAsync();

        fixture.AssertForbidden();

        Assert.Equal(1, fixture.HubHandler.CallCount);

        fixture.Users.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("not-exists")]
    [InlineData("deleted")]
    [InlineData("cannot-authenticate")]
    public async Task HandleAsync_Server_InvalidUserState_ShouldForbid(string failure)
    {
        using var fixture = new Fixture(UAuthMode.SemiHybrid);

        var active = CreateActiveUser();

        UserRuntimeRecord? user = failure switch
        {
            "missing" => null,

            "not-exists" => active with
            {
                Exists = false
            },

            "deleted" => active with
            {
                IsDeleted = true
            },

            "cannot-authenticate" => active with
            {
                CanAuthenticate = false
            },

            _ => throw new ArgumentOutOfRangeException(
                nameof(failure))
        };

        fixture.SetupUser(user);

        // AllowInactive must not bypass these checks.
        fixture.SetEndpoint(allowInactive: true);

        await fixture.ExecuteAsync();

        fixture.AssertForbidden();
        fixture.VerifyNoAuthorityValidation();
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque, false)]
    [InlineData(UAuthMode.PureOpaque, true)]
    [InlineData(UAuthMode.Hybrid, false)]
    [InlineData(UAuthMode.Hybrid, true)]
    [InlineData(UAuthMode.SemiHybrid, false)]
    [InlineData(UAuthMode.SemiHybrid, true)]
    public async Task HandleAsync_Server_InactiveUser_ShouldRequireExplicitException(
    UAuthMode mode,
    bool allowInactive)
    {
        using var fixture = new Fixture(mode);

        fixture.SetEndpoint(
            allowInactive: allowInactive);

        fixture.SetupUser(CreateActiveUser() with
        {
            IsActive = false
        });

        await fixture.ExecuteAsync();

        if (allowInactive)
        {
            fixture.AssertAllowed();
        }
        else
        {
            fixture.AssertForbidden();
        }

        fixture.VerifyNoAuthorityValidation();
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task HandleAsync_Server_ActiveUser_ShouldAllow(UAuthMode mode)
    {
        using var fixture = new Fixture(mode);

        fixture.SetupUser(CreateActiveUser());

        await fixture.ExecuteAsync();

        fixture.AssertAllowed();
        fixture.VerifyNoAuthorityValidation();
    }

    [Theory]
    [InlineData(UserStatus.Active, false, true)]
    [InlineData(UserStatus.Active, true, true)]
    [InlineData(UserStatus.Suspended, false, false)]
    [InlineData(UserStatus.Suspended, true, true)]
    [InlineData(UserStatus.SelfSuspended, false, false)]
    [InlineData(UserStatus.SelfSuspended, true, true)]
    [InlineData(UserStatus.Disabled, false, false)]
    [InlineData(UserStatus.Disabled, true, false)]
    [InlineData(UserStatus.Locked, true, false)]
    [InlineData(UserStatus.RiskHold, true, false)]
    [InlineData(UserStatus.PendingActivation, true, false)]
    [InlineData(UserStatus.PendingVerification, true, false)]
    [InlineData(UserStatus.Unknown, true, false)]
    public async Task HandleAsync_ResourceSemiHybrid_ShouldEnforceAuthoritativeUserStatus(UserStatus status, bool allowInactive, bool expectedAllowed)
    {
        using var fixture = new Fixture(
            UAuthMode.SemiHybrid,
            resource: true);

        fixture.SetEndpoint(
            hubValidated: true,
            allowInactive: allowInactive);

        fixture.SetHubResponse(
            CreateHubResponse(status));

        await fixture.ExecuteAsync();

        if (expectedAllowed)
        {
            fixture.AssertAllowed();
        }
        else
        {
            fixture.AssertForbidden();
        }

        Assert.Equal(1, fixture.HubHandler.CallCount);

        fixture.Users.VerifyNoOtherCalls();
        fixture.Lineage.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task HandleAsync_ResourceOpaqueMode_ValidTrustedSession_ShouldAllow(
    UAuthMode mode)
    {
        using var fixture = new Fixture(
            mode,
            resource: true);

        fixture.SetTrustedValidation(
            CreateActiveLineage());

        await fixture.ExecuteAsync();

        fixture.AssertAllowed();
        fixture.VerifyNoAuthorityValidation();
        fixture.Users.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task HandleAsync_ResourceOpaqueMode_MissingTrustedValidation_ShouldForbid(
        UAuthMode mode)
    {
        using var fixture = new Fixture(
            mode,
            resource: true);

        await fixture.ExecuteAsync();

        fixture.AssertForbidden();
        fixture.VerifyNoAuthorityValidation();
        fixture.Users.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData("revoked")]
    [InlineData("expired")]
    [InlineData("tenant")]
    [InlineData("user")]
    public async Task HandleAsync_ResourceOpaqueMode_InvalidTrustedValidation_ShouldForbid(string failure)
    {
        using var fixture = new Fixture(
            UAuthMode.Hybrid,
            resource: true);

        var validation = failure switch
        {
            "revoked" => SessionValidationResult.Invalid(
                SessionState.Revoked),

            "expired" => SessionValidationResult.Invalid(
                SessionState.Expired),

            "tenant" => CreateActiveLineage(
                tenant: TenantKey.FromExternal("tenant-b")),

            "user" => CreateActiveLineage(
                user: UserKey.New()),

            _ => throw new ArgumentOutOfRangeException(
                nameof(failure))
        };

        fixture.SetTrustedValidation(validation);

        await fixture.ExecuteAsync();

        fixture.AssertForbidden();
        fixture.VerifyNoAuthorityValidation();
        fixture.Users.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(UserStatus.Active, false, true)]
    [InlineData(UserStatus.Suspended, false, false)]
    [InlineData(UserStatus.Suspended, true, true)]
    [InlineData(UserStatus.SelfSuspended, true, true)]
    [InlineData(UserStatus.Disabled, true, false)]
    [InlineData(UserStatus.Unknown, true, false)]
    public async Task HandleAsync_ResourceOpaqueMode_ShouldEnforceTrustedUserStatus(UserStatus status, bool allowInactive, bool expectedAllowed)
    {
        using var fixture = new Fixture(
            UAuthMode.Hybrid,
            resource: true);

        fixture.SetEndpoint(
            allowInactive: allowInactive);

        fixture.SetTrustedValidation(
            CreateActiveLineage(status));

        await fixture.ExecuteAsync();

        if (expectedAllowed)
        {
            fixture.AssertAllowed();
        }
        else
        {
            fixture.AssertForbidden();
        }

        fixture.VerifyNoAuthorityValidation();
        fixture.Users.VerifyNoOtherCalls();
    }
}
