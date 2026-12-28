using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class SurrogateResponseWriterTests
{
    [Theory]
    [InlineData(SurrogateKind.SessionId)]
    [InlineData(SurrogateKind.AccessToken)]
    [InlineData(SurrogateKind.RefreshToken)]
    public void None_delivery_should_not_write_credentials(SurrogateKind kind)
    {
        var setup = CreateWriter(CreateResponse());
        var context = TestHttpContext.Create();

        setup.Writer.WriteInternal(context, kind, "secret-token");

        context.Response.Headers.Should().BeEmpty();
        setup.CookieManager.WriteCount.Should().Be(0);
        setup.CookiePolicy.BuildCount.Should().Be(0);
    }

    [Theory]
    [InlineData(SurrogateKind.SessionId)]
    [InlineData(SurrogateKind.AccessToken)]
    [InlineData(SurrogateKind.RefreshToken)]
    public void Header_delivery_should_write_correct_grant(SurrogateKind kind)
    {
        var delivery = new EffectiveSurrogateTransport(
            kind,
            TokenFormat.Opaque,
            SurrogateTransport.Header,
            name: "Authorization",
            headerFormat: HeaderValueFormat.Bearer);

        var setup = CreateWriter(CreateResponse(kind, delivery));
        var context = TestHttpContext.Create();

        setup.Writer.WriteInternal(context, kind, "secret-token");

        context.Response.Headers.Authorization.ToString()
            .Should().Be("Bearer secret-token");

        setup.CookieManager.WriteCount.Should().Be(0);
        setup.CookiePolicy.BuildCount.Should().Be(0);
    }

    [Fact]
    public void Raw_header_delivery_should_not_add_bearer_prefix()
    {
        var delivery = new EffectiveSurrogateTransport(
            SurrogateKind.AccessToken,
            TokenFormat.Jwt,
            SurrogateTransport.Header,
            name: "Authorization",
            headerFormat: HeaderValueFormat.Raw);

        var setup = CreateWriter(
            CreateResponse(SurrogateKind.AccessToken, delivery));

        var context = TestHttpContext.Create();

        setup.Writer.WriteInternal(
            context,
            SurrogateKind.AccessToken,
            "raw-token");

        context.Response.Headers.Authorization.ToString()
            .Should().Be("raw-token");
    }

    [Fact]
    public void Header_delivery_should_support_custom_header_name()
    {
        var delivery = new EffectiveSurrogateTransport(
            SurrogateKind.AccessToken,
            TokenFormat.Jwt,
            SurrogateTransport.Header,
            name: "X-UAuth-Token",
            headerFormat: HeaderValueFormat.Raw);

        var setup = CreateWriter(
            CreateResponse(SurrogateKind.AccessToken, delivery));

        var context = TestHttpContext.Create();

        setup.Writer.WriteInternal(
            context,
            SurrogateKind.AccessToken,
            "custom-token");

        context.Response.Headers["X-UAuth-Token"].ToString()
            .Should().Be("custom-token");

        context.Response.Headers.ContainsKey("Authorization")
            .Should().BeFalse();
    }

    [Fact]
    public void Header_delivery_should_replace_existing_header()
    {
        var delivery = new EffectiveSurrogateTransport(
            SurrogateKind.AccessToken,
            TokenFormat.Jwt,
            SurrogateTransport.Header,
            name: "Authorization",
            headerFormat: HeaderValueFormat.Bearer);

        var setup = CreateWriter(
            CreateResponse(SurrogateKind.AccessToken, delivery));

        var context = TestHttpContext.Create();
        context.Response.Headers.Authorization = "Bearer old-token";

        setup.Writer.WriteInternal(
            context,
            SurrogateKind.AccessToken,
            "new-token");

        context.Response.Headers.Authorization.ToString()
            .Should().Be("Bearer new-token");
    }

    [Theory]
    [InlineData(SurrogateKind.SessionId)]
    [InlineData(SurrogateKind.AccessToken)]
    [InlineData(SurrogateKind.RefreshToken)]
    public void Cookie_delivery_should_write_correct_credential(SurrogateKind kind)
    {
        var cookie = new UAuthCookieOptions
        {
            Name = "uauth-credential"
        };

        var delivery = new EffectiveSurrogateTransport(
            kind,
            TokenFormat.Opaque,
            SurrogateTransport.Cookie,
            cookie: cookie);

        var setup = CreateWriter(CreateResponse(kind, delivery));
        var context = TestHttpContext.Create();

        setup.Writer.WriteInternal(context, kind, "cookie-token");

        setup.CookieManager.WriteCount.Should().Be(1);
        setup.CookieManager.LastName.Should().Be("uauth-credential");
        setup.CookieManager.LastValue.Should().Be("cookie-token");
        setup.CookieManager.LastContext.Should().BeSameAs(context);

        setup.CookiePolicy.BuildCount.Should().Be(1);
        setup.CookiePolicy.LastKind.Should().Be(kind);
        setup.CookiePolicy.LastDelivery.Should().BeSameAs(delivery);
        setup.CookiePolicy.LastAuth.Should().BeSameAs(setup.Auth);

        setup.CookieManager.LastOptions
            .Should().BeSameAs(setup.CookiePolicy.CookieOptions);
    }

    [Theory]
    [InlineData(SurrogateKind.SessionId)]
    [InlineData(SurrogateKind.AccessToken)]
    [InlineData(SurrogateKind.RefreshToken)]
    public void Cookie_delivery_without_options_should_throw(SurrogateKind kind)
    {
        var delivery = new EffectiveSurrogateTransport(
            kind,
            TokenFormat.Opaque,
            SurrogateTransport.Cookie);

        var setup = CreateWriter(CreateResponse(kind, delivery));
        var context = TestHttpContext.Create();

        Action act = () =>
            setup.Writer.WriteInternal(context, kind, "token");

        act.Should()
            .Throw<InvalidOperationException>()
            .WithMessage("*Cookie options missing*");

        setup.CookieManager.WriteCount.Should().Be(0);
        setup.CookiePolicy.BuildCount.Should().Be(0);
    }

    [Theory]
    [InlineData(SurrogateKind.SessionId)]
    [InlineData(SurrogateKind.AccessToken)]
    [InlineData(SurrogateKind.RefreshToken)]
    public void Body_delivery_should_throw_not_supported(SurrogateKind kind)
    {
        var delivery = new EffectiveSurrogateTransport(
            kind,
            TokenFormat.Opaque,
            SurrogateTransport.Body);

        var setup = CreateWriter(CreateResponse(kind, delivery));
        var context = TestHttpContext.Create();

        Action act = () =>
            setup.Writer.WriteInternal(context, kind, "token");

        act.Should()
            .Throw<NotSupportedException>()
            .WithMessage("*Body transport is not supported for surrogate*");

        setup.CookieManager.WriteCount.Should().Be(0);
    }

    [Fact]
    public void Unsupported_grant_kind_should_throw()
    {
        var setup = CreateWriter(CreateResponse());
        var context = TestHttpContext.Create();

        Action act = () =>
            setup.Writer.WriteInternal(
                context,
                (SurrogateKind)999,
                "token");

        act.Should()
            .Throw<ArgumentOutOfRangeException>()
            .WithParameterName("kind");
    }

    [Fact]
    public void Header_policy_failure_should_propagate()
    {
        var delivery = new EffectiveSurrogateTransport(
            SurrogateKind.AccessToken,
            TokenFormat.Jwt,
            SurrogateTransport.Header,
            name: "Authorization",
            headerFormat: (HeaderValueFormat)999);

        var setup = CreateWriter(
            CreateResponse(SurrogateKind.AccessToken, delivery));

        var context = TestHttpContext.Create();

        Action act = () =>
            setup.Writer.WriteInternal(
                context,
                SurrogateKind.AccessToken,
                "token");

        act.Should()
            .Throw<InvalidOperationException>()
            .WithMessage("*Unsupported header token format*");

        context.Response.Headers.ContainsKey("Authorization")
            .Should().BeFalse();
    }

    [Fact]
    public void Mismatched_grant_kind_should_throw()
    {
        var delivery = new EffectiveSurrogateTransport(
            SurrogateKind.RefreshToken,
            TokenFormat.Opaque,
            SurrogateTransport.Header,
            name: "Authorization");

        var setup = CreateWriter(
            CreateResponse(SurrogateKind.AccessToken, delivery));

        var context = TestHttpContext.Create();

        Action act = () =>
            setup.Writer.WriteInternal(
                context,
                SurrogateKind.AccessToken,
                "token");

        act.Should()
            .Throw<InvalidOperationException>()
            .WithMessage("*does not match*");

        context.Response.Headers.Should().BeEmpty();
        setup.CookieManager.WriteCount.Should().Be(0);
    }

    [Fact]
    public void Unsupported_delivery_mode_should_throw()
    {
        var delivery = new EffectiveSurrogateTransport(
            SurrogateKind.AccessToken,
            TokenFormat.Jwt,
            (SurrogateTransport)999);

        var setup = CreateWriter(
            CreateResponse(SurrogateKind.AccessToken, delivery));

        var context = TestHttpContext.Create();

        Action act = () =>
            setup.Writer.WriteInternal(
                context,
                SurrogateKind.AccessToken,
                "token");

        act.Should()
            .Throw<InvalidOperationException>()
            .WithMessage("*Unsupported surrogate transport*");

        context.Response.Headers.Should().BeEmpty();
        setup.CookieManager.WriteCount.Should().Be(0);
    }

    private static WriterSetup CreateWriter(EffectiveAuthResponse response)
    {
        var auth = AuthFlowTestFactory.CreateLogin(isAuthenticated: true, response: response);
        var accessor = new FakeAuthFlowContextAccessor(auth);
        var cookieManager = new FakeCookieManager();
        var cookiePolicy = new FakeCookiePolicyBuilder();

        var writer = new SurrogateResponseWriter(
            accessor,
            cookieManager,
            cookiePolicy,
            new UAuthHeaderPolicyBuilder());

        return new WriterSetup(
            writer,
            auth,
            cookieManager,
            cookiePolicy);
    }

    private static EffectiveAuthResponse CreateResponse(SurrogateKind? kind = null, EffectiveSurrogateTransport? delivery = null)
    {
        var session = EffectiveSurrogateTransport.Disabled(SurrogateKind.SessionId);
        var access = EffectiveSurrogateTransport.Disabled(SurrogateKind.AccessToken);
        var refresh = EffectiveSurrogateTransport.Disabled(SurrogateKind.RefreshToken);

        switch (kind)
        {
            case SurrogateKind.SessionId:
                session = delivery!;
                break;

            case SurrogateKind.AccessToken:
                access = delivery!;
                break;

            case SurrogateKind.RefreshToken:
                refresh = delivery!;
                break;
        }

        return new EffectiveAuthResponse(
            session,
            access,
            refresh,
            EffectiveRedirectResponse.Disabled);
    }

    private sealed record WriterSetup(
        SurrogateResponseWriter Writer,
        AuthFlowContext Auth,
        FakeCookieManager CookieManager,
        FakeCookiePolicyBuilder CookiePolicy);

    private sealed class FakeAuthFlowContextAccessor
        : IAuthFlowContextAccessor
    {
        public FakeAuthFlowContextAccessor(AuthFlowContext current)
        {
            Current = current;
        }

        public AuthFlowContext Current { get; }
    }

    private sealed class FakeCookieManager : IUAuthCookieManager
    {
        public int WriteCount { get; private set; }
        public HttpContext? LastContext { get; private set; }
        public string? LastName { get; private set; }
        public string? LastValue { get; private set; }
        public CookieOptions? LastOptions { get; private set; }

        public void Write(
            HttpContext context,
            string name,
            string value,
            CookieOptions options)
        {
            WriteCount++;
            LastContext = context;
            LastName = name;
            LastValue = value;
            LastOptions = options;
        }

        public bool TryRead(
            HttpContext context,
            string name,
            out string value)
        {
            value = string.Empty;
            return false;
        }

        public void Delete(HttpContext context, string name)
        {
        }
    }

    private sealed class FakeCookiePolicyBuilder : IUAuthCookiePolicyBuilder
    {
        public int BuildCount { get; private set; }
        public SurrogateKind? LastKind { get; private set; }
        public EffectiveSurrogateTransport? LastDelivery { get; private set; }
        public AuthFlowContext? LastAuth { get; private set; }

        public CookieOptions CookieOptions { get; } = new()
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.Strict
        };

        public CookieOptions Build(EffectiveSurrogateTransport delivery, AuthFlowContext context, SurrogateKind kind)
        {
            BuildCount++;
            LastDelivery = delivery;
            LastAuth = context;
            LastKind = kind;

            return CookieOptions;
        }
    }
}
