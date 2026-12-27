using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.ResourceApi;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using System.Net;
using System.Security.Claims;

namespace CodeBeam.UltimateAuth.Tests.Unit.ResourceApi;

public sealed class RemoteHubValidationServiceTests
{
    private const string AccessToken = "test-jwt-access-token";
    private static readonly TenantKey Tenant = TenantKey.FromExternal("tenant-a");
    private static readonly UserKey User = UserKey.New();
    private static readonly AuthSessionId Session = TestIds.Session("semi-hybrid-session");
    private static readonly SessionChainId Chain = SessionChainId.New();
    private static readonly SessionRootId Root = SessionRootId.New();
    private static readonly DeviceId Device = TestDevice.Default().DeviceId!.Value;
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData("https://uauth.test/gateway")]
    [InlineData("https://uauth.test/gateway/")]
    public async Task ValidationRequest_ShouldPreserveHubDeploymentPrefix(string baseUrl)
    {
        using var fixture = CreateFixture(baseUrl);

        await ValidateAsync(fixture);

        fixture.Handler.RequestUri.Should().Be(new Uri("https://uauth.test/gateway/auth/validate"));
    }

    [Fact]
    public async Task ValidationRequest_ShouldRejectMissingTenantContextBeforeSending()
    {
        using var fixture = CreateFixture();
        fixture.Options.Hub.EnableTenantHeader = true;
        fixture.Context.Items.Remove(UAuthConstants.HttpItems.TenantContextKey);

        var result = await ValidateAsync(fixture);

        result.IsValid.Should().BeFalse();
        fixture.Handler.CallCount.Should().Be(0);
    }

    [Fact]
    public async Task ValidationRequest_ShouldUseHubAccessTokenCookieAndResolvedTenant()
    {
        using var fixture = CreateFixture("https://uauth.test/gateway");
        var hub = fixture.Options.Hub;
        hub.EndpointBasePath = "/identity/";
        hub.EnableTenantRoute = true;
        hub.EnableTenantHeader = true;
        hub.TenantHeaderName = "X-Hub-Tenant";
        hub.AccessTokenTransport = SurrogateTransport.Cookie;
        hub.AccessTokenCookieName = "hub-at";
        fixture.Context.Request.Headers[hub.TenantHeaderName] = "incoming-value";
        fixture.Context.Request.Headers.Cookie = "unrelated=browser-cookie";

        var result = await ValidateAsync(fixture);

        result.IsValid.Should().BeTrue();
        fixture.Handler.RequestUri.Should().Be(new Uri("https://uauth.test/gateway/tenant-a/identity/validate"));
        fixture.Handler.Authorization.Should().BeNull();
        fixture.Handler.Cookie.Should().Be($"hub-at={AccessToken}");
        fixture.Handler.Tenant.Should().Be(Tenant.Value);
        fixture.Handler.Validation.Should().Be(nameof(UAuthValidationRequirement.HubValidated));
    }

    [Fact]
    public async Task ValidateAsync_ShouldSendExpectedHubValidationRequest()
    {
        using var fixture = CreateFixture();

        var result = await ValidateAsync(fixture);

        result.IsValid.Should().BeTrue();

        fixture.Handler.Method.Should().Be(HttpMethod.Post);

        fixture.Handler.RequestUri.Should().Be(
            new Uri("https://uauth.test/auth/validate"));

        fixture.Handler.Authorization.Should()
            .Be($"Bearer {AccessToken}");

        fixture.Handler.Validation.Should()
            .Be(nameof(UAuthValidationRequirement.HubValidated));

        fixture.Handler.DeviceId.Should().Be(Device.Value);

        fixture.Handler.CallCount.Should().Be(1);

        fixture.Credentials.Verify(x => x.ResolveAsync(
            fixture.Context,
            It.IsAny<EffectiveSurrogateTransport>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_ValidHubResponse_ShouldReturnActiveResult()
    {
        using var fixture = CreateFixture();

        var result = await ValidateAsync(fixture);

        result.IsValid.Should().BeTrue();
        result.State.Should().Be(SessionState.Active);

        result.Tenant.Should().Be(Tenant);
        result.UserKey.Should().Be(User);
        result.SessionId.Should().Be(Session);
        result.ChainId.Should().Be(Chain);
        result.RootId.Should().Be(Root);
        result.BoundDeviceId.Should().Be(Device);
        result.AuthenticatedAt.Should().Be(Now);
        result.UserStatus.Should().Be(UserStatus.Active);

        fixture.Context.Items[
            UAuthConstants.HttpItems.SessionValidationResult]
            .Should().BeSameAs(result);
    }

    [Fact]
    public async Task ValidateAsync_UnauthenticatedPrincipal_ShouldReject()
    {
        using var fixture = CreateFixture();

        fixture.Context.User = new ClaimsPrincipal(
            new ClaimsIdentity(CreateClaims()));

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);

        fixture.Handler.CallCount.Should().Be(0);
        fixture.Credentials.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(ClaimTypes.NameIdentifier)]
    [InlineData("sid")]
    [InlineData("device_id")]
    public async Task ValidateAsync_MissingClaim_ShouldReject(
        string claimType)
    {
        using var fixture = CreateFixture();

        fixture.Context.User = CreatePrincipal(
            CreateClaims().Where(x => x.Type != claimType));

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);

        fixture.Handler.CallCount.Should().Be(0);
        fixture.Credentials.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(ClaimTypes.NameIdentifier)]
    [InlineData("sid")]
    [InlineData("device_id")]
    public async Task ValidateAsync_DuplicateClaim_ShouldReject(
        string claimType)
    {
        using var fixture = CreateFixture();

        var claims = CreateClaims();

        claims.Add(claims.Single(x => x.Type == claimType));

        fixture.Context.User = CreatePrincipal(claims);

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);

        fixture.Handler.CallCount.Should().Be(0);
        fixture.Credentials.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(ClaimTypes.NameIdentifier, " ")]
    [InlineData("sid", "invalid")]
    [InlineData("device_id", "invalid")]
    public async Task ValidateAsync_InvalidClaim_ShouldReject(
        string claimType,
        string value)
    {
        using var fixture = CreateFixture();

        fixture.Context.User = CreatePrincipal(
            CreateClaims()
                .Where(x => x.Type != claimType)
                .Append(new Claim(claimType, value)));

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);

        fixture.Handler.CallCount.Should().Be(0);
        fixture.Credentials.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_MissingSurrogate_ShouldReject()
    {
        using var fixture = CreateFixture();

        fixture.Credentials
            .Setup(x => x.ResolveAsync(
                fixture.Context,
                It.IsAny<EffectiveSurrogateTransport>()))
            .ReturnsAsync((ResolvedSurrogate?)null);

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);

        fixture.Handler.CallCount.Should().Be(0);
    }

    [Theory]
    [InlineData(SurrogateKind.SessionId)]
    [InlineData(SurrogateKind.RefreshToken)]
    public async Task ValidateAsync_WrongCredentialKind_ShouldReject(SurrogateKind kind)
    {
        using var fixture = CreateFixture();

        fixture.Credentials
            .Setup(x => x.ResolveAsync(
                fixture.Context,
                It.IsAny<EffectiveSurrogateTransport>()))
            .ReturnsAsync(CreateSurrogate(kind));

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);

        fixture.Handler.CallCount.Should().Be(0);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ValidateAsync_RejectPolicy_ShouldRejectDeviceMismatch(
        bool missingDevice)
    {
        using var fixture = CreateFixture();

        fixture.Options.Auth.Device.MismatchBehavior =
            DeviceMismatchBehavior.Reject;

        var requestDevice = missingDevice
            ? default(DeviceId)
            : TestDevice.Alternative().DeviceId!.Value;

        SetupDevice(fixture, requestDevice);

        var result = await ValidateAsync(fixture);

        result.IsValid.Should().BeFalse();
        result.State.Should().Be(SessionState.DeviceMismatch);

        fixture.Handler.CallCount.Should().Be(0);

        fixture.Context.Items.ContainsKey(
            UAuthConstants.HttpItems.SessionValidationResult)
            .Should().BeFalse();
    }

    [Fact]
    public async Task ValidateAsync_AllowPolicy_ShouldForwardActualRequestDevice()
    {
        using var fixture = CreateFixture();

        fixture.Options.Auth.Device.MismatchBehavior =
            DeviceMismatchBehavior.Allow;

        var requestDevice =
            TestDevice.Alternative().DeviceId!.Value;

        SetupDevice(fixture, requestDevice);

        var result = await ValidateAsync(fixture);

        result.IsValid.Should().BeTrue();

        // The actual request device must be forwarded.
        fixture.Handler.DeviceId.Should()
            .Be(requestDevice.Value);

        // The original credential binding must remain unchanged.
        result.BoundDeviceId.Should().Be(Device);
    }

    [Fact]
    public async Task ValidateAsync_AllowPolicy_MissingDevice_ShouldNotForwardTokenDevice()
    {
        using var fixture = CreateFixture();

        fixture.Options.Auth.Device.MismatchBehavior =
            DeviceMismatchBehavior.Allow;

        SetupDevice(fixture, default);

        var result = await ValidateAsync(fixture);

        result.IsValid.Should().BeTrue();

        fixture.Handler.DeviceId.Should().BeNull();

        result.BoundDeviceId.Should().Be(Device);
    }

    [Fact]
    public async Task ValidateAsync_AllowPolicy_ShouldNotBypassHubDeviceBinding()
    {
        using var fixture = CreateFixture();

        fixture.Options.Auth.Device.MismatchBehavior =
            DeviceMismatchBehavior.Allow;

        var otherDevice =
            TestDevice.Alternative().DeviceId!.Value;

        SetupDevice(fixture, otherDevice);

        SetResponse(fixture, CreateValidResponse() with
        {
            BoundDeviceId = otherDevice
        });

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task ValidateAsync_HubReturnsNonSuccess_ShouldFailClosed(
        HttpStatusCode statusCode)
    {
        using var fixture = CreateFixture();

        fixture.Handler.OnSendAsync = (_, _) =>
            Task.FromResult(new HttpResponseMessage(statusCode));

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);

        fixture.Handler.CallCount.Should().Be(1);
    }

    [Fact]
    public async Task ValidateAsync_HubReturnsJsonNull_ShouldFailClosed()
    {
        using var fixture = CreateFixture();

        SetResponse(fixture, null);

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);
    }

    [Theory]
    [InlineData(SessionState.Revoked)]
    [InlineData(SessionState.Expired)]
    [InlineData(SessionState.NotFound)]
    [InlineData(SessionState.Invalid)]
    [InlineData(SessionState.SecurityMismatch)]
    [InlineData(SessionState.DeviceMismatch)]
    public async Task ValidateAsync_HubReturnsInvalidState_ShouldFailClosed(
        SessionState state)
    {
        using var fixture = CreateFixture();

        SetResponse(fixture, CreateValidResponse() with
        {
            State = state
        });

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);
    }

    [Fact]
    public async Task ValidateAsync_HubReturnsStandardValidation_ShouldFailClosed()
    {
        using var fixture = CreateFixture();

        SetResponse(fixture, CreateValidResponse() with
        {
            Validation = UAuthValidationRequirement.Standard
        });

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);
    }

    [Fact]
    public async Task ValidateAsync_HubReturnsMissingSnapshot_ShouldFailClosed()
    {
        using var fixture = CreateFixture();

        SetResponse(fixture, CreateValidResponse() with
        {
            Snapshot = null
        });

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);
    }

    [Fact]
    public async Task ValidateAsync_HubReturnsMissingIdentity_ShouldFailClosed()
    {
        using var fixture = CreateFixture();

        SetResponse(fixture, CreateValidResponse() with
        {
            Snapshot = new AuthStateSnapshot
            {
                Identity = null!,
                Claims = ClaimsSnapshot.Empty
            }
        });

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);
    }

    [Theory]
    [InlineData("user")]
    [InlineData("tenant")]
    [InlineData("device")]
    [InlineData("missing-device")]
    public async Task ValidateAsync_HubReturnsBindingMismatch_ShouldFailClosed(
        string mismatch)
    {
        using var fixture = CreateFixture();

        var dto = CreateValidResponse();

        var snapshot = dto.Snapshot!;

        dto = dto with
        {
            Snapshot = snapshot with
            {
                Identity = snapshot.Identity with
                {
                    UserKey = mismatch == "user"
                        ? UserKey.New()
                        : User,

                    Tenant = mismatch == "tenant"
                        ? TenantKey.FromExternal("tenant-b")
                        : Tenant
                }
            },

            BoundDeviceId = mismatch switch
            {
                "device" => TestDevice.Alternative().DeviceId,
                "missing-device" => null,
                _ => Device
            }
        };

        SetResponse(fixture, dto);

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ValidateAsync_HubReturnsIncompleteLineage_ShouldFailClosed(
        bool missingChain)
    {
        using var fixture = CreateFixture();

        var dto = CreateValidResponse() with
        {
            ChainId = missingChain ? null : Chain,
            RootId = missingChain ? Root : null
        };

        SetResponse(fixture, dto);

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);
    }

    [Fact]
    public async Task ValidateAsync_HubReturnsMalformedJson_ShouldFailClosed()
    {
        using var fixture = CreateFixture();

        fixture.Handler.OnSendAsync = (_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("invalid-json")
            });

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);
    }

    [Fact]
    public async Task ValidateAsync_HubUnavailable_ShouldFailClosed()
    {
        using var fixture = CreateFixture();

        fixture.Handler.OnSendAsync = (_, _) =>
            Task.FromException<HttpResponseMessage>(
                new HttpRequestException("Hub unavailable"));

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);
    }

    [Fact]
    public async Task ValidateAsync_HubTimeout_ShouldFailClosed()
    {
        using var fixture = CreateFixture();

        fixture.Handler.OnSendAsync = (_, _) =>
            Task.FromException<HttpResponseMessage>(
                new TaskCanceledException("Hub timeout"));

        var result = await ValidateAsync(fixture);

        AssertInvalid(result, fixture);
    }

    [Fact]
    public async Task ValidateAsync_CallerCancellation_ShouldPropagate()
    {
        using var fixture = CreateFixture();

        using var cts = CancellationTokenSource
            .CreateLinkedTokenSource(
                TestContext.Current.CancellationToken);

        fixture.Handler.OnSendAsync = async (_, ct) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);

            return new HttpResponseMessage(HttpStatusCode.OK);
        };

        var task = fixture.Sut.ValidateAsync(
            fixture.Context,
            cts.Token);

        cts.Cancel();

        var act = async () => await task;

        await act.Should()
            .ThrowAsync<OperationCanceledException>();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ValidateAsync_SameRequest_ShouldCacheResult(bool valid)
    {
        using var fixture = CreateFixture();

        if (!valid)
        {
            SetResponse(fixture, CreateValidResponse() with
            {
                State = SessionState.Revoked
            });
        }

        var first = await ValidateAsync(fixture);
        var second = await ValidateAsync(fixture);

        first.IsValid.Should().Be(valid);

        second.Should().BeSameAs(first);

        fixture.Handler.CallCount.Should().Be(1);

        fixture.Credentials.Verify(x => x.ResolveAsync(
            fixture.Context,
            It.IsAny<EffectiveSurrogateTransport>()), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_DifferentRequests_ShouldNotShareCache()
    {
        using var fixture = CreateFixture();

        var first = await ValidateAsync(fixture);

        var secondContext = CreateHttpContext(
            fixture.Services);

        fixture.Credentials
            .Setup(x => x.ResolveAsync(secondContext, It.IsAny<EffectiveSurrogateTransport>()))
            .ReturnsAsync(CreateSurrogate());

        fixture.DeviceResolver
            .Setup(x => x.ResolveAsync(secondContext))
            .ReturnsAsync(new DeviceInfo
            {
                DeviceId = Device
            });

        var second = await fixture.Sut.ValidateAsync(
            secondContext,
            TestContext.Current.CancellationToken);

        first.IsValid.Should().BeTrue();
        second.IsValid.Should().BeTrue();

        second.Should().NotBeSameAs(first);

        fixture.Handler.CallCount.Should().Be(2);
    }

    // Helpers

    private static Fixture CreateFixture(string baseUrl = "https://uauth.test")
    {
        var options = new UAuthResourceApiOptions();

        options.Auth.Mode = UAuthMode.SemiHybrid;

        options.Auth.Device.MismatchBehavior =
            DeviceMismatchBehavior.Reject;

        var credentials =
            new Mock<ISurrogateResolver>(
                MockBehavior.Strict);

        var deviceResolver =
            new Mock<IDeviceResolver>(MockBehavior.Strict);

        var services = new ServiceCollection()
            .AddSingleton(deviceResolver.Object)
            .BuildServiceProvider();

        var context = CreateHttpContext(services);

        credentials
            .Setup(x => x.ResolveAsync(context, It.IsAny<EffectiveSurrogateTransport>()))
            .ReturnsAsync(CreateSurrogate());

        deviceResolver
            .Setup(x => x.ResolveAsync(context))
            .ReturnsAsync(new DeviceInfo
            {
                DeviceId = Device
            });

        var handler = new RecordingHttpHandler();

        var client = new HttpClient(handler)
        {
            BaseAddress = new Uri(baseUrl)
        };

        var sut = new RemoteHubValidationService(
            client,
            credentials.Object,
            Options.Create(options));

        var fixture = new Fixture(
            sut,
            context,
            credentials,
            deviceResolver,
            handler,
            options,
            services,
            client);

        SetResponse(fixture, CreateValidResponse());

        return fixture;
    }

    private static DefaultHttpContext CreateHttpContext(
        IServiceProvider services)
    {
        var context = new DefaultHttpContext
        {
            RequestServices = services,
            User = CreatePrincipal()
        };

        context.Items[
            UAuthConstants.HttpItems.TenantContextKey] =
            UAuthTenantContext.Resolved(Tenant);

        return context;
    }

    private static List<Claim> CreateClaims()
    {
        return
        [
            new Claim(ClaimTypes.NameIdentifier, User.Value),
            new Claim("sid", Session.Value),
            new Claim("device_id", Device.Value)
        ];
    }

    private static ClaimsPrincipal CreatePrincipal(
        IEnumerable<Claim>? claims = null)
    {
        return new ClaimsPrincipal(new ClaimsIdentity(
            claims ?? CreateClaims(),
            UAuthConstants.SchemeDefaults.GlobalScheme));
    }

    private static ResolvedSurrogate CreateSurrogate(SurrogateKind kind = SurrogateKind.AccessToken)
    {
        return new ResolvedSurrogate
        {
            Kind = kind,
            Value = AccessToken,
            TenantId = Tenant.Value,
            Device = new DeviceInfo
            {
                DeviceId = Device
            }
        };
    }

    private static AuthValidationResult CreateValidResponse()
    {
        return new AuthValidationResult
        {
            State = SessionState.Active,

            Validation =
                UAuthValidationRequirement.HubValidated,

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
                    UserStatus = UserStatus.Active
                },

                Claims = ClaimsSnapshot.Empty
            }
        };
    }

    private static void SetupDevice(
        Fixture fixture,
        DeviceId deviceId)
    {
        fixture.DeviceResolver
            .Setup(x => x.ResolveAsync(fixture.Context))
            .ReturnsAsync(new DeviceInfo
            {
                DeviceId = deviceId
            });
    }

    private static void SetResponse(
        Fixture fixture,
        AuthValidationResult? response)
    {
        fixture.Handler.OnSendAsync = (_, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(response)
            });
    }

    private static Task<SessionValidationResult> ValidateAsync(
        Fixture fixture)
    {
        return fixture.Sut.ValidateAsync(
            fixture.Context,
            TestContext.Current.CancellationToken);
    }

    private static void AssertInvalid(
        SessionValidationResult result,
        Fixture fixture)
    {
        result.IsValid.Should().BeFalse();
        result.State.Should().Be(SessionState.Invalid);

        fixture.Context.Items.ContainsKey(
            UAuthConstants.HttpItems.SessionValidationResult)
            .Should().BeFalse();
    }

    private sealed record Fixture(
        RemoteHubValidationService Sut,
        DefaultHttpContext Context,
        Mock<ISurrogateResolver> Credentials,
        Mock<IDeviceResolver> DeviceResolver,
        RecordingHttpHandler Handler,
        UAuthResourceApiOptions Options,
        ServiceProvider Services,
        HttpClient Client) : IDisposable
    {
        public void Dispose()
        {
            Client.Dispose();
            Services.Dispose();
        }
    }

    private sealed class RecordingHttpHandler : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        public HttpMethod? Method { get; private set; }

        public Uri? RequestUri { get; private set; }

        public string? Authorization { get; private set; }

        public string? Cookie { get; private set; }

        public string? Tenant { get; private set; }

        public string? Validation { get; private set; }

        public string? DeviceId { get; private set; }

        public Func<
            HttpRequestMessage,
            CancellationToken,
            Task<HttpResponseMessage>> OnSendAsync
        { get; set; }
                = (_, _) => Task.FromResult(
                    new HttpResponseMessage(HttpStatusCode.OK));

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            CallCount++;

            Method = request.Method;
            RequestUri = request.RequestUri;

            Cookie = request.Headers.TryGetValues("Cookie", out var cookies) ? cookies.Single() : null;
            Tenant = request.Headers.TryGetValues("X-Hub-Tenant", out var tenants) ? tenants.Single() : null;
            Authorization =
                request.Headers.Authorization?.ToString();

            Validation = request.Headers.TryGetValues(
                UAuthConstants.Headers.Validation,
                out var validationValues)
                    ? validationValues.SingleOrDefault()
                    : null;

            DeviceId = request.Headers.TryGetValues(
                UAuthConstants.Headers.DeviceId,
                out var deviceValues)
                    ? deviceValues.SingleOrDefault()
                    : null;

            return OnSendAsync(request, cancellationToken);
        }
    }
}
