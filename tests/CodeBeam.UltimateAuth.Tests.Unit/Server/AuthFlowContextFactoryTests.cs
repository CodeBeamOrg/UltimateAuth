using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Server;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.RateLimiting;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Moq;
using System.Security.Claims;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class AuthFlowContextFactoryTests
{
    private static readonly TenantKey Tenant = TenantKey.FromExternal("tenant-a");
    private static readonly UserKey User = UserKey.New();

    private static readonly AuthSessionId Session = TestIds.Session("semi-hybrid-session");
    private static readonly SessionChainId Chain = SessionChainId.New();
    private static readonly SessionRootId Root = SessionRootId.New();

    private static readonly DeviceId Device = TestDevice.Default().DeviceId!.Value;

    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    private const string Scheme = UAuthConstants.SchemeDefaults.GlobalScheme;

    private const UAuthApplicationProfile Profile = UAuthApplicationProfile.BlazorWasm;
    private const AuthFlowType FlowType = AuthFlowType.ApiAccess;

    private readonly Mock<IApplicationProfileReader> _profileReader = new(MockBehavior.Strict);
    private readonly Mock<IPrimaryTokenResolver> _primaryTokenResolver = new(MockBehavior.Strict);
    private readonly Mock<IEffectiveServerOptionsProvider> _optionsProvider = new(MockBehavior.Strict);
    private readonly Mock<IAuthResponseResolver> _responseResolver = new(MockBehavior.Strict);
    private readonly Mock<IDeviceResolver> _deviceResolver = new(MockBehavior.Strict);
    private readonly Mock<IDeviceContextFactory> _deviceContextFactory = new(MockBehavior.Strict);
    private readonly Mock<ISessionValidator> _sessionValidator = new(MockBehavior.Strict);
    private readonly Mock<ISessionLineageValidator> _lineageValidator = new(MockBehavior.Strict);
    private readonly Mock<IAuthenticationService> _authentication = new(MockBehavior.Strict);
    private readonly Mock<IClock> _clock = new(MockBehavior.Strict);

    private readonly DefaultHttpContext _http = new();

    private readonly UAuthServerOptions _options;

    private readonly EffectiveUAuthServerOptions _effective;

    private readonly EffectiveAuthResponse _response;

    private readonly DeviceContext _deviceContext =
        TestDevice.Default();

    private readonly AuthFlowContextFactory _sut;

    private CancellationToken Ct =>
        TestContext.Current.CancellationToken;

    public AuthFlowContextFactoryTests()
    {
        _options = new UAuthServerOptions
        {
            AuthMode = UAuthMode.SemiHybrid
        };

        _options.Validation.Default =
            UAuthValidationRequirement.Standard;

        _options.Session.DeviceMismatchBehavior =
            DeviceMismatchBehavior.Reject;

        _effective = new EffectiveUAuthServerOptions
        {
            Mode = UAuthMode.SemiHybrid,
            Options = _options
        };

        _response = AuthFlowTestFactory.New(
            mode: UAuthMode.SemiHybrid).Response;

        var deviceInfo = new DeviceInfo
        {
            DeviceId = Device
        };

        _http.Items[UAuthConstants.HttpItems.TenantContextKey] =
            UAuthTenantContext.Resolved(Tenant);

        _http.RequestServices = new ServiceCollection()
            .AddSingleton<IAuthenticationService>(
                _authentication.Object)
            .BuildServiceProvider();

        _profileReader
            .Setup(x => x.ReadAsync(_http))
            .ReturnsAsync(Profile);

        _optionsProvider
            .Setup(x => x.GetEffective(_http, Profile))
            .Returns(_effective);

        _primaryTokenResolver
            .Setup(x => x.Resolve(UAuthMode.SemiHybrid))
            .Returns(PrimaryTokenKind.AccessToken);

        _responseResolver
            .Setup(x => x.Resolve(
                UAuthMode.SemiHybrid,
                FlowType,
                Profile,
                _effective))
            .Returns(_response);

        _deviceResolver
            .Setup(x => x.ResolveAsync(_http))
            .ReturnsAsync(deviceInfo);

        _deviceContextFactory
            .Setup(x => x.Create(deviceInfo))
            .Returns(_deviceContext);

        _clock
            .SetupGet(x => x.UtcNow)
            .Returns(Now);

        var authorityValidator =
            new SemiHybridAuthorityValidator(
                _lineageValidator.Object,
                _clock.Object);

        _sut = new AuthFlowContextFactory(
            _profileReader.Object,
            _primaryTokenResolver.Object,
            _optionsProvider.Object,
            _responseResolver.Object,
            _deviceResolver.Object,
            _deviceContextFactory.Object,
            _sessionValidator.Object,
            authorityValidator,
            _clock.Object);
    }

    private static ClaimsPrincipal CreatePrincipal(
        string? subject,
        string? sessionId = null,
        string? deviceId = null)
    {
        var claims = new List<Claim>
        {
            new("sid", sessionId ?? Session.Value),
            new("device_id", deviceId ?? Device.Value)
        };

        if (subject is not null)
        {
            claims.Add(new Claim(
                ClaimTypes.NameIdentifier,
                subject));
        }

        return new ClaimsPrincipal(
            new ClaimsIdentity(claims, Scheme));
    }

    private void SetupAuthentication(
        AuthenticateResult result)
    {
        _authentication
            .Setup(x => x.AuthenticateAsync(
                _http,
                Scheme))
            .ReturnsAsync(result);
    }

    private void SetupSuccessfulAuthentication(
        ClaimsPrincipal? principal = null)
    {
        principal ??= CreatePrincipal(User.Value);

        SetupAuthentication(
            AuthenticateResult.Success(
                new AuthenticationTicket(
                    principal,
                    Scheme)));
    }

    private void RequireHubValidation()
    {
        _options.Validation.Default =
            UAuthValidationRequirement.HubValidated;
    }

    private static SessionValidationResult CreateActiveLineage(
        TenantKey? tenant = null,
        UserKey? user = null,
        AuthSessionId? session = null,
        DeviceId? device = null)
    {
        return SessionValidationResult.Active(
            tenant: tenant ?? Tenant,
            userKey: user ?? User,
            sessionId: session ?? Session,
            chainId: Chain,
            rootId: Root,
            claims: ClaimsSnapshot.Empty,
            authenticatedAt: Now,
            boundDeviceId: device ?? Device);
    }

    private void SetupLineage(
        SessionValidationResult result)
    {
        _lineageValidator
            .Setup(x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionCredentialPurpose.MetadataOnly,
                Ct))
            .ReturnsAsync(result);
    }

    private async Task<AuthFlowContext> CreateAsync()
    {
        return await _sut.CreateAsync(
            _http,
            FlowType,
            Ct);
    }

    private static void AssertAnonymous(
        AuthFlowContext result)
    {
        Assert.False(result.IsAuthenticated);
        Assert.Null(result.UserKey);
        Assert.Null(result.Session);
    }

    private void VerifyNoSessionValidation()
    {
        _sessionValidator.VerifyNoOtherCalls();
        _lineageValidator.VerifyNoOtherCalls();
    }

    // Authentication failures

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CreateAsync_SemiHybrid_AuthenticationFailed_ShouldRemainAnonymous(
        bool requireHub)
    {
        if (requireHub)
        {
            RequireHubValidation();
        }

        SetupAuthentication(
            AuthenticateResult.Fail("Invalid JWT"));

        var result = await CreateAsync();

        AssertAnonymous(result);
        VerifyNoSessionValidation();
    }

    [Fact]
    public async Task CreateAsync_SemiHybrid_NoAuthenticationResult_ShouldRemainAnonymous()
    {
        RequireHubValidation();

        SetupAuthentication(
            AuthenticateResult.NoResult());

        var result = await CreateAsync();

        AssertAnonymous(result);
        VerifyNoSessionValidation();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public async Task CreateAsync_SemiHybrid_InvalidSubject_ShouldRemainAnonymous(
        string? subject)
    {
        RequireHubValidation();

        SetupSuccessfulAuthentication(
            CreatePrincipal(subject));

        var result = await CreateAsync();

        AssertAnonymous(result);
        VerifyNoSessionValidation();
    }

    // Standard validation

    [Fact]
    public async Task CreateAsync_SemiHybrid_Standard_ShouldAuthenticateWithoutSession()
    {
        SetupSuccessfulAuthentication();

        var result = await CreateAsync();

        Assert.True(result.IsAuthenticated);
        Assert.Equal(User, result.UserKey);
        Assert.Null(result.Session);

        Assert.Equal(UAuthMode.SemiHybrid, result.EffectiveMode);
        Assert.Equal(Profile, result.ApplicationProfile);
        Assert.Equal(FlowType, result.FlowType);
        Assert.Equal(Tenant, result.Tenant);
        Assert.Equal(_deviceContext, result.Device);

        Assert.Equal(
            PrimaryTokenKind.AccessToken,
            result.PrimaryTokenKind);

        Assert.Same(_options, result.Options);
        Assert.Same(_response, result.Response);

        _authentication.Verify(
            x => x.AuthenticateAsync(_http, Scheme),
            Times.Once);

        VerifyNoSessionValidation();

        _clock.VerifyNoOtherCalls();
    }

    // Successful authoritative validation

    [Fact]
    public async Task CreateAsync_SemiHybrid_HubValidated_ShouldCreateSessionContext()
    {
        RequireHubValidation();
        SetupSuccessfulAuthentication();

        SessionValidationContext? captured = null;

        _lineageValidator
            .Setup(x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionCredentialPurpose.MetadataOnly,
                Ct))
            .Callback<
                SessionValidationContext,
                SessionCredentialPurpose,
                CancellationToken>(
                (context, _, _) => captured = context)
            .ReturnsAsync(CreateActiveLineage());

        var result = await CreateAsync();

        Assert.True(result.IsAuthenticated);
        Assert.Equal(User, result.UserKey);

        Assert.NotNull(result.Session);

        Assert.Equal(User, result.Session.UserKey);
        Assert.Equal(Session, result.Session.SessionId);
        Assert.Equal(Chain, result.Session.ChainId);
        Assert.Equal(Device, result.Session.BoundDeviceId);
        Assert.Equal(SessionState.Active, result.Session.State);

        Assert.NotNull(captured);

        Assert.Equal(Tenant, captured.Tenant);
        Assert.Equal(Session, captured.SessionId);
        Assert.Equal(_deviceContext, captured.Device);
        Assert.Equal(Now, captured.Now);

        Assert.Same(
            _options.Session,
            captured.SessionOptions);

        _lineageValidator.Verify(
            x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionCredentialPurpose.MetadataOnly,
                Ct),
            Times.Once);

        _lineageValidator.VerifyNoOtherCalls();
        _sessionValidator.VerifyNoOtherCalls();
    }

    // Invalid authoritative validation

    [Theory]
    [InlineData(SessionState.Revoked)]
    [InlineData(SessionState.Expired)]
    [InlineData(SessionState.NotFound)]
    [InlineData(SessionState.Invalid)]
    [InlineData(SessionState.SecurityMismatch)]
    [InlineData(SessionState.DeviceMismatch)]
    [InlineData(SessionState.Unsupported)]
    public async Task CreateAsync_SemiHybrid_InvalidLineage_ShouldRemainAnonymous(
        SessionState state)
    {
        RequireHubValidation();
        SetupSuccessfulAuthentication();

        SetupLineage(
            SessionValidationResult.Invalid(state));

        var result = await CreateAsync();

        AssertAnonymous(result);

        _lineageValidator.Verify(
            x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionCredentialPurpose.MetadataOnly,
                Ct),
            Times.Once);

        _sessionValidator.VerifyNoOtherCalls();
    }

    // Binding integrity

    [Theory]
    [InlineData("tenant")]
    [InlineData("user")]
    [InlineData("session")]
    [InlineData("device")]
    public async Task CreateAsync_SemiHybrid_LineageBindingMismatch_ShouldRemainAnonymous(
        string mismatch)
    {
        RequireHubValidation();
        SetupSuccessfulAuthentication();

        var validation = mismatch switch
        {
            "tenant" => CreateActiveLineage(
                tenant: TenantKey.FromExternal("tenant-b")),

            "user" => CreateActiveLineage(
                user: UserKey.New()),

            "session" => CreateActiveLineage(
                session: TestIds.Session("other-session")),

            "device" => CreateActiveLineage(
                device: TestDevice.Alternative().DeviceId!.Value),

            _ => throw new ArgumentOutOfRangeException(
                nameof(mismatch))
        };

        SetupLineage(validation);

        var result = await CreateAsync();

        AssertAnonymous(result);

        _lineageValidator.Verify(
            x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionCredentialPurpose.MetadataOnly,
                Ct),
            Times.Once);

        _sessionValidator.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task CreateAsync_SemiHybrid_DeviceMismatch_ShouldRemainAnonymous()
    {
        RequireHubValidation();

        SetupSuccessfulAuthentication(
            CreatePrincipal(
                User.Value,
                deviceId: TestDevice.Alternative()
                    .DeviceId!.Value.Value));

        var result = await CreateAsync();

        AssertAnonymous(result);

        VerifyNoSessionValidation();
    }

    [Fact]
    public async Task CreateAsync_SemiHybrid_InvalidSessionClaim_ShouldRemainAnonymous()
    {
        RequireHubValidation();

        SetupSuccessfulAuthentication(
            CreatePrincipal(
                User.Value,
                sessionId: "invalid"));

        var result = await CreateAsync();

        AssertAnonymous(result);

        VerifyNoSessionValidation();
    }

    // Request-scoped validation reuse

    [Fact]
    public async Task CreateAsync_SemiHybrid_RepeatedHubValidation_ShouldReuseLineageResult()
    {
        RequireHubValidation();
        SetupSuccessfulAuthentication();
        SetupLineage(CreateActiveLineage());

        var first = await CreateAsync();
        var second = await CreateAsync();

        Assert.True(first.IsAuthenticated);
        Assert.True(second.IsAuthenticated);

        Assert.Equal(User, first.UserKey);
        Assert.Equal(User, second.UserKey);

        Assert.NotNull(first.Session);
        Assert.NotNull(second.Session);

        Assert.Equal(Session, first.Session.SessionId);
        Assert.Equal(Session, second.Session.SessionId);

        _lineageValidator.Verify(
            x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionCredentialPurpose.MetadataOnly,
                Ct),
            Times.Once);

        _sessionValidator.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(UAuthEndpoint.GetMyIdentifiers, false)]
    [InlineData(UAuthEndpoint.ProfileGetSelf, false)]
    [InlineData(UAuthEndpoint.GetMyRoles, false)]
    [InlineData(UAuthEndpoint.ProfileUpdateSelf, true)]
    [InlineData(UAuthEndpoint.Logout, true)]
    public async Task CreateAsync_SemiHybrid_ShouldHonorEndpointClassification(UAuthEndpoint endpoint, bool requiresHub)
    {
        _http.SetEndpoint(new Endpoint(
            _ => Task.CompletedTask,
            new EndpointMetadataCollection(
                UAuthEndpointClassification.Get(endpoint)),
            endpoint.ToString()));

        SetupSuccessfulAuthentication();

        if (requiresHub)
        {
            SetupLineage(CreateActiveLineage());
        }

        var result = await CreateAsync();

        Assert.True(result.IsAuthenticated);
        Assert.Equal(User, result.UserKey);

        if (requiresHub)
        {
            Assert.NotNull(result.Session);

            _lineageValidator.Verify(
                x => x.ValidateAsync(
                    It.IsAny<SessionValidationContext>(),
                    SessionCredentialPurpose.MetadataOnly,
                    Ct),
                Times.Once);
        }
        else
        {
            Assert.Null(result.Session);
            _lineageValidator.VerifyNoOtherCalls();
        }

        _sessionValidator.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task CreateAsync_SemiHybrid_EndpointOverride_ShouldRequireHubValidation()
    {
        const UAuthEndpoint endpoint =
            UAuthEndpoint.GetMyIdentifiers;

        _http.SetEndpoint(new Endpoint(
            _ => Task.CompletedTask,
            new EndpointMetadataCollection(
                UAuthEndpointClassification.Get(endpoint)),
            endpoint.ToString()));

        _options.Validation.Endpoints[endpoint] =
            UAuthValidationRequirement.HubValidated;

        SetupSuccessfulAuthentication();
        SetupLineage(CreateActiveLineage());

        var result = await CreateAsync();

        Assert.True(result.IsAuthenticated);
        Assert.Equal(User, result.UserKey);
        Assert.NotNull(result.Session);

        _lineageValidator.Verify(
            x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionCredentialPurpose.MetadataOnly,
                Ct),
            Times.Once);

        _sessionValidator.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(UAuthEndpoint.Logout)]
    [InlineData(UAuthEndpoint.GetMyChains)]
    [InlineData(UAuthEndpoint.RevokeMyChain)]
    [InlineData(UAuthEndpoint.RevokeAllMyChains)]
    public async Task CreateAsync_SemiHybrid_MandatoryHubValidation_CannotBeDowngraded(UAuthEndpoint endpoint)
    {
        _http.SetEndpoint(new Endpoint(
            _ => Task.CompletedTask,
            new EndpointMetadataCollection(
                UAuthEndpointClassification.Get(endpoint)),
            endpoint.ToString()));

        _options.Validation.Default =
            UAuthValidationRequirement.Standard;

        _options.Validation.Endpoints[endpoint] =
            UAuthValidationRequirement.Standard;

        SetupSuccessfulAuthentication();

        SetupLineage(
            SessionValidationResult.Invalid(
                SessionState.Revoked));

        var result = await CreateAsync();

        AssertAnonymous(result);

        _lineageValidator.Verify(
            x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionCredentialPurpose.MetadataOnly,
                Ct),
            Times.Once);

        _sessionValidator.VerifyNoOtherCalls();
    }
}
