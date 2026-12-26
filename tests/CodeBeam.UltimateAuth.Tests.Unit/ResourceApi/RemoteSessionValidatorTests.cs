using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Infrastructure;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.ResourceApi;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.Extensions.Options;
using System.Net;
using System.Net.Http.Json;

namespace CodeBeam.UltimateAuth.Tests.Unit.ResourceApi;

public sealed class RemoteSessionValidatorTests
{
    private const string SessionValue = "session-00000000000000000000000000000001";

    private static readonly TenantKey Tenant = TenantKey.FromExternal("tenant-a");

    [Theory]
    [InlineData("https://uauth.test/gateway")]
    [InlineData("https://uauth.test/gateway/")]
    public async Task ValidationRequest_ShouldPreserveHubDeploymentPrefix(string baseUrl)
    {
        var handler = new TestHttpMessageHandler { Response = CreateFailureResponse(HttpStatusCode.NotFound) };
        var sut = CreateSut(handler, baseUrl: baseUrl);

        await sut.ValidateSessionAsync(CreateValidationContext(), TestContext.Current.CancellationToken);

        handler.RequestUri.Should().Be(new Uri("https://uauth.test/gateway/auth/validate"));
    }

    [Theory]
    [InlineData("/identity", false, false, "/gateway/identity/validate")]
    [InlineData("identity/", false, true, "/gateway/identity/validate")]
    [InlineData("/identity/", true, false, "/gateway/tenant-a/identity/validate")]
    [InlineData("identity/v2", true, true, "/gateway/tenant-a/identity/v2/validate")]
    public async Task ValidationRequest_ShouldUseHubRoutingAndSessionHeader(
        string endpointBasePath, bool route, bool header, string expectedPath)
    {
        var hub = new UAuthResourceHubOptions
        {
            EndpointBasePath = endpointBasePath,
            EnableTenantRoute = route,
            EnableTenantHeader = header,
            TenantHeaderName = "X-Hub-Tenant",
            SessionTransport = SurrogateTransport.Header,
            SessionHeaderName = "X-Hub-Session",
            SessionHeaderFormat = HeaderValueFormat.Raw
        };
        string? session = null;
        string? tenant = null;
        var handler = new TestHttpMessageHandler
        {
            OnSendAsync = (request, _) =>
            {
                session = request.Headers.TryGetValues(hub.SessionHeaderName, out var sessions) ? sessions.Single() : null;
                tenant = request.Headers.TryGetValues(hub.TenantHeaderName, out var tenants) ? tenants.Single() : null;
                return Task.FromResult(CreateFailureResponse(HttpStatusCode.Unauthorized));
            }
        };
        var sut = CreateSut(handler, new UAuthResourceApiOptions { Hub = hub }, "https://uauth.test/gateway/");
        var context = CreateValidationContext();

        await sut.ValidateSessionAsync(context, TestContext.Current.CancellationToken);

        handler.RequestUri.Should().Be(new Uri("https://uauth.test" + expectedPath));
        handler.Cookie.Should().BeNull();
        session.Should().Be(context.SessionId.Value);
        tenant.Should().Be(header ? Tenant.Value : null);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task ValidationRequest_ShouldRejectMissingTenantBeforeSending(bool route, bool header)
    {
        var handler = new TestHttpMessageHandler();
        var options = new UAuthResourceApiOptions();
        options.Hub.EnableTenantRoute = route;
        options.Hub.EnableTenantHeader = header;
        var sut = CreateSut(handler, options);

        var result = await sut.ValidateSessionAsync(
            CreateValidationContext() with { Tenant = TenantKey.Single },
            TestContext.Current.CancellationToken);

        result.IsValid.Should().BeFalse();
        handler.RequestUri.Should().BeNull();
    }

    [Fact]
    public async Task ValidateSessionAsync_ShouldPostSessionCookieToValidationEndpoint()
    {
        var handler = new TestHttpMessageHandler
        {
            Response = CreateFailureResponse(HttpStatusCode.Unauthorized)
        };

        var sut = CreateSut(handler);
        var context = CreateValidationContext();

        await sut.ValidateSessionAsync(
            context,
            ct: TestContext.Current.CancellationToken);

        handler.Method.Should().Be(HttpMethod.Post);

        handler.RequestUri.Should()
            .Be(new Uri("https://uauth.test/auth/validate"));

        handler.Cookie.Should()
            .Be($"{UAuthConstants.Cookies.SessionId}={context.SessionId.Value}");

        handler.Body.Should().BeNull();
    }

    [Fact]
    public async Task ValidateSessionAsync_ShouldUseConfiguredHubSessionCookieName()
    {
        var handler = new TestHttpMessageHandler
        {
            Response = CreateFailureResponse(HttpStatusCode.Unauthorized)
        };

        var options = new UAuthResourceApiOptions
        {
            Hub = new UAuthResourceHubOptions
            {
                SessionCookieName = "custom-session"
            }
        };

        var sut = CreateSut(handler, options);
        var context = CreateValidationContext();

        await sut.ValidateSessionAsync(
            context,
            ct: TestContext.Current.CancellationToken);

        handler.Cookie.Should()
            .Be($"custom-session={context.SessionId.Value}");
    }

    [Theory]
    [InlineData("session-00000000000000000000000000000001")]
    [InlineData("session-00000000000000000000000000000002")]
    public async Task ValidateSessionAsync_ShouldSendExactRequestedSession(string sessionValue)
    {
        var handler = new TestHttpMessageHandler
        {
            Response = CreateFailureResponse(HttpStatusCode.Unauthorized)
        };

        var sut = CreateSut(handler);

        var context = CreateValidationContext() with
        {
            SessionId = AuthSessionId.Parse(sessionValue, null)
        };

        await sut.ValidateSessionAsync(context, ct: TestContext.Current.CancellationToken);

        handler.Cookie.Should().Be($"{UAuthConstants.Cookies.SessionId}={sessionValue}");
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task ValidateSessionAsync_WhenHubReturnsNonSuccess_ShouldReturnNotFound(HttpStatusCode statusCode)
    {
        var handler = new TestHttpMessageHandler
        {
            Response = CreateFailureResponse(statusCode)
        };

        var sut = CreateSut(handler);

        var context = CreateValidationContext();

        var result =
            await sut.ValidateSessionAsync(context, ct: TestContext.Current.CancellationToken);

        result.IsValid.Should().BeFalse();
        result.State.Should().Be(SessionState.NotFound);

        result.SessionId.Should()
            .Be(context.SessionId);
    }

    [Fact]
    public async Task ValidateSessionAsync_WhenHubReturnsJsonNull_ShouldReturnInvalid()
    {
        var handler = new TestHttpMessageHandler
        {
            Response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create<AuthValidationResult?>(null)
            }
        };

        var sut = CreateSut(handler);
        var context = CreateValidationContext();

        var result = await sut.ValidateSessionAsync(
            context,
            ct: TestContext.Current.CancellationToken);

        result.IsValid.Should().BeFalse();
        result.State.Should().Be(SessionState.Invalid);
        result.SessionId.Should().Be(context.SessionId);
    }

    [Fact]
    public async Task ValidateSessionAsync_WhenHubReturnsInvalidResult_ShouldMapResult()
    {
        var dto = new AuthValidationResult
        {
            State = SessionState.Revoked,
            Snapshot = null
        };

        var handler = new TestHttpMessageHandler
        {
            Response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(dto)
            }
        };

        var sut = CreateSut(handler);

        var result =
            await sut.ValidateSessionAsync(
                CreateValidationContext(), ct: TestContext.Current.CancellationToken);

        result.IsValid.Should().BeFalse();
        result.State.Should().Be(SessionState.Revoked);
    }

    [Fact]
    public async Task ValidateSessionAsync_WhenCancelled_ShouldPropagateCancellation()
    {
        var handler = new TestHttpMessageHandler
        {
            OnSendAsync = async (_, ct) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, ct);

                return new HttpResponseMessage(HttpStatusCode.OK);
            }
        };

        var sut = CreateSut(handler);

        using var cts = new CancellationTokenSource();

        var task = sut.ValidateSessionAsync(
            CreateValidationContext(),
            cts.Token);

        cts.Cancel();

        var act = async () => await task;

        await act.Should()
            .ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task ValidateSessionAsync_WhenHubReturnsValidSnapshot_ShouldReturnActiveResult()
    {
        var authenticatedAt =
            new DateTimeOffset(
                2026, 1, 1, 10, 30, 0,
                TimeSpan.Zero);

        var sessionId =
            AuthSessionId.Parse(SessionValue, null);

        var chainId = SessionChainId.New();
        var rootId = SessionRootId.New();

        var dto = new AuthValidationResult
        {
            State = SessionState.Active,
            ChainId = chainId,
            RootId = rootId,

            Snapshot = new AuthStateSnapshot
            {
                Identity = new AuthIdentitySnapshot
                {
                    Tenant = Tenant,
                    UserKey = UserKey.Parse("user-123", null),
                    AuthenticatedAt = authenticatedAt
                },
                Claims = ClaimsSnapshot.Empty
            }
        };

        var handler = new TestHttpMessageHandler
        {
            Response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(dto)
            }
        };

        var sut = CreateSut(handler);

        var result = await sut.ValidateSessionAsync(
            CreateValidationContext(), ct: TestContext.Current.CancellationToken);

        result.IsValid.Should().BeTrue();
        result.State.Should().Be(SessionState.Active);

        result.Tenant.Should().Be(Tenant);
        result.UserKey.Should()
            .Be(UserKey.Parse("user-123", null));

        result.SessionId.Should().Be(sessionId);
        result.ChainId.Should().Be(chainId);
        result.RootId.Should().Be(rootId);

        result.AuthenticatedAt.Should().Be(authenticatedAt);
        result.Claims.Should().NotBeNull();
    }


    [Fact]
    public async Task ValidateSessionAsync_WhenHubReturnsValidWithoutIdentity_ShouldReturnInvalid()
    {
        var dto = new AuthValidationResult
        {
            State = SessionState.Active,
            ChainId = SessionChainId.New(),
            RootId = SessionRootId.New(),

            Snapshot = new AuthStateSnapshot
            {
                Identity = null!,
                Claims = ClaimsSnapshot.Empty
            }
        };

        var handler = new TestHttpMessageHandler
        {
            Response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(dto)
            }
        };

        var sut = CreateSut(handler);

        var result = await sut.ValidateSessionAsync(
            CreateValidationContext(), ct: TestContext.Current.CancellationToken);

        result.IsValid.Should().BeFalse();
    }

    [Fact]
    public async Task ValidateSessionAsync_WhenHubReturnsValidWithoutSnapshot_ShouldReturnInvalid()
    {
        var dto = new AuthValidationResult
        {
            State = SessionState.Active,
            ChainId = SessionChainId.New(),
            RootId = SessionRootId.New(),

            Snapshot = null
        };

        var handler = new TestHttpMessageHandler
        {
            Response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(dto)
            }
        };

        var sut = CreateSut(handler);

        var result = await sut.ValidateSessionAsync(
            CreateValidationContext(), ct: TestContext.Current.CancellationToken);

        result.IsValid.Should().BeFalse();
    }

    [Fact]
    public void ToDomain_WhenIsValidFalseButStateActive_ShouldFailClosed()
    {
        var dto = new AuthValidationResult
        {
            State = SessionState.Active,
        };

        var result = SessionValidationMapper.ToDomain(dto, AuthSessionId.Parse(SessionValue, null));

        result.IsValid.Should().BeFalse();
        result.State.Should().NotBe(SessionState.Active);
    }

    [Fact]
    public void ToDomain_WhenIsValidTrueButStateIsRevoked_ShouldFailClosed()
    {
        var dto = new AuthValidationResult
        {
            State = SessionState.Revoked,
            ChainId = SessionChainId.New(),
            RootId = SessionRootId.New(),

            Snapshot = new AuthStateSnapshot
            {
                Identity = new AuthIdentitySnapshot
                {
                    Tenant = Tenant,
                    UserKey = UserKey.Parse(
                        "user-1",
                        null)
                },
                Claims = ClaimsSnapshot.Empty
            }
        };

        var result =
            SessionValidationMapper.ToDomain(dto, AuthSessionId.Parse(SessionValue, null));

        result.IsValid.Should().BeFalse();
        result.State.Should().Be(SessionState.Revoked);
    }


    [Fact]
    public async Task ValidateSessionAsync_WhenDeviceIdExists_ShouldForwardDeviceId()
    {
        var handler = new TestHttpMessageHandler
        {
            Response = CreateFailureResponse(HttpStatusCode.Unauthorized)
        };

        var sut = CreateSut(handler);

        var context = CreateValidationContext() with
        {
            Device = TestDevice.Default()
        };

        await sut.ValidateSessionAsync(
            context,
            ct: TestContext.Current.CancellationToken);

        handler.DeviceId.Should().Be(context.Device.DeviceId!.Value.Value);
    }

    [Fact]
    public async Task ValidateSessionAsync_WhenDeviceIdIsMissing_ShouldNotForwardDeviceId()
    {
        var handler = new TestHttpMessageHandler
        {
            Response = CreateFailureResponse(HttpStatusCode.Unauthorized)
        };

        var sut = CreateSut(handler);

        var context = CreateValidationContext() with
        {
            Device = DeviceContext.Anonymous()
        };

        await sut.ValidateSessionAsync(
            context,
            ct: TestContext.Current.CancellationToken);

        handler.DeviceId.Should().BeNull();
    }

    [Theory]
    [InlineData(UserStatus.Active)]
    [InlineData(UserStatus.Suspended)]
    [InlineData(UserStatus.SelfSuspended)]
    [InlineData(UserStatus.Disabled)]
    public void ToDomain_ShouldPreserveValidatedUserStatus(UserStatus status)
    {
        var dto = new AuthValidationResult
        {
            State = SessionState.Active,
            ChainId = SessionChainId.New(),
            RootId = SessionRootId.New(),
            Snapshot = new AuthStateSnapshot
            {
                Identity = new AuthIdentitySnapshot
                {
                    Tenant = Tenant,
                    UserKey = UserKey.FromString("user-1"),
                    UserStatus = status
                },
                Claims = ClaimsSnapshot.Empty
            }
        };

        var sessionId = AuthSessionId.Parse(SessionValue, null);

        var result = SessionValidationMapper.ToDomain(dto, sessionId);

        Assert.True(result.IsValid);
        Assert.Equal(status, result.UserStatus);
    }


    private static RemoteSessionValidator CreateSut(TestHttpMessageHandler handler, UAuthResourceApiOptions? options = null, string baseUrl = "https://uauth.test")
    {
        var httpClient = new HttpClient(handler)
        {
            BaseAddress = new Uri(baseUrl)
        };

        return new RemoteSessionValidator(httpClient, Options.Create(options ?? new UAuthResourceApiOptions()));
    }

    private static SessionValidationContext CreateValidationContext()
    {
        return new SessionValidationContext
        {
            Tenant = Tenant,
            SessionId = AuthSessionId.Parse(SessionValue, null),
            Now = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero),
            Device = DeviceContext.Anonymous(),
            SessionOptions = new UAuthSessionOptions()
        };
    }

    private static HttpResponseMessage CreateFailureResponse(HttpStatusCode statusCode)
    {
        return new HttpResponseMessage(statusCode);
    }

    private sealed class TestHttpMessageHandler : HttpMessageHandler
    {
        public HttpResponseMessage Response { get; set; } = new(HttpStatusCode.OK);

        public Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>>? OnSendAsync { get; set; }

        public HttpMethod? Method { get; private set; }
        public Uri? RequestUri { get; private set; }
        public string? Body { get; private set; }
        public string? Cookie { get; private set; }
        public string? DeviceId { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Method = request.Method;
            RequestUri = request.RequestUri;
            DeviceId = request.Headers.TryGetValues("X-UDID", out var values) ? values.SingleOrDefault() : null;

            if (request.Content is not null)
            {
                Body = await request.Content.ReadAsStringAsync(
                    cancellationToken);
            }

            if (request.Headers.TryGetValues(
                    "Cookie",
                    out var cookieValues))
            {
                Cookie = cookieValues.SingleOrDefault();
            }

            if (OnSendAsync is not null)
            {
                return await OnSendAsync(
                    request,
                    cancellationToken);
            }

            return Response;
        }
    }
}
