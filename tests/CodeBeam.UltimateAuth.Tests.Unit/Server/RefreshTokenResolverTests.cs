using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Flows;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.AspNetCore.Http;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class RefreshTokenResolverTests
{
    private const string RefreshToken = "valid-refresh-token";

    [Fact]
    public void Resolve_WhenAuthFlowIsMissing_ShouldReturnNull()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Cookie = $"uar={RefreshToken}";

        var accessor = new Mock<IAuthFlowContextAccessor>();

        var sut = new RefreshTokenResolver(accessor.Object);

        sut.Resolve(context).Should().BeNull();
    }

    [Theory]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public void Resolve_WhenCookieIsConfigured_ShouldResolveRefreshCookie(UAuthMode mode)
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Cookie =
            $"uar={RefreshToken}";

        var sut = CreateSut(
            CreateCookieDelivery(),
            mode);

        sut.Resolve(context).Should().Be(RefreshToken);
    }

    [Theory]
    [InlineData(HeaderValueFormat.Bearer, "Bearer valid-refresh-token")]
    [InlineData(HeaderValueFormat.Raw, "valid-refresh-token")]
    public void Resolve_WhenHeaderIsConfigured_ShouldResolveRefreshHeader(HeaderValueFormat format, string headerValue)
    {
        var context = new DefaultHttpContext();

        context.Request.Headers["uar"] = headerValue;

        var sut = CreateSut(
            CreateHeaderDelivery("uar", format));

        sut.Resolve(context).Should().Be(RefreshToken);
    }

    [Fact]
    public void Resolve_WhenCustomCookieIsConfigured_ShouldUseCustomCookie()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Cookie =
            $"uar=wrong-token; custom-refresh={RefreshToken}";

        var sut = CreateSut(
            CreateCookieDelivery("custom-refresh"));

        sut.Resolve(context).Should().Be(RefreshToken);
    }

    [Fact]
    public void Resolve_WhenCustomHeaderIsConfigured_ShouldUseCustomHeader()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers["uar"] = "Bearer wrong-token";

        context.Request.Headers["X-Custom-Refresh"] =
            $"Bearer {RefreshToken}";

        var sut = CreateSut(
            CreateHeaderDelivery("X-Custom-Refresh"));

        sut.Resolve(context).Should().Be(RefreshToken);
    }

    [Fact]
    public void Resolve_WhenCookieIsConfigured_ShouldIgnoreLegacyRefreshHeader()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Cookie =
            $"uar={RefreshToken}";

        context.Request.Headers["X-Refresh-Token"] =
            "Bearer wrong-token";

        var sut = CreateSut(CreateCookieDelivery());

        sut.Resolve(context).Should().Be(RefreshToken);
    }

    [Fact]
    public void Resolve_WhenCookieIsMissing_ShouldNotFallbackToLegacyHeader()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers["X-Refresh-Token"] =
            $"Bearer {RefreshToken}";

        var sut = CreateSut(CreateCookieDelivery());

        sut.Resolve(context).Should().BeNull();
    }

    [Fact]
    public void Resolve_WhenLegacyHeaderIsExplicitlyConfigured_ShouldResolveIt()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers["X-Refresh-Token"] =
            $"Bearer {RefreshToken}";

        var sut = CreateSut(
            CreateHeaderDelivery("X-Refresh-Token"));

        sut.Resolve(context).Should().Be(RefreshToken);
    }

    [Fact]
    public void Resolve_WhenHeaderIsConfigured_ShouldIgnoreCookie()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Cookie =
            "uar=wrong-token";

        context.Request.Headers["uar"] =
            $"Bearer {RefreshToken}";

        var sut = CreateSut(CreateHeaderDelivery());

        sut.Resolve(context).Should().Be(RefreshToken);
    }

    [Fact]
    public void Resolve_WhenHeaderIsMissing_ShouldNotFallbackToCookie()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Cookie =
            $"uar={RefreshToken}";

        var sut = CreateSut(CreateHeaderDelivery());

        sut.Resolve(context).Should().BeNull();
    }

    [Fact]
    public void Resolve_WhenHeaderIsMalformed_ShouldNotFallbackToCookie()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers["uar"] =
            "Basic invalid-token";

        context.Request.Headers.Cookie =
            $"uar={RefreshToken}";

        var sut = CreateSut(CreateHeaderDelivery());

        sut.Resolve(context).Should().BeNull();
    }

    [Fact]
    public void Resolve_ShouldNotUseSessionOrAccessTokenAsRefreshToken()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Cookie =
            "uas=session-token; uat=access-token";

        context.Request.Headers.Authorization =
            "Bearer access-token";

        var sut = CreateSut(CreateCookieDelivery());

        sut.Resolve(context).Should().BeNull();
    }

    [Fact]
    public void Resolve_WhenRefreshDeliveryIsDisabled_ShouldReturnNull()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Cookie =
            $"uar={RefreshToken}";

        context.Request.Headers["uar"] =
            $"Bearer {RefreshToken}";

        var sut = CreateSut(
            EffectiveSurrogateTransport.Disabled(SurrogateKind.RefreshToken),
            UAuthMode.PureOpaque);

        sut.Resolve(context).Should().BeNull();
    }

    [Fact]
    public void Resolve_ShouldNeverUseQueryString()
    {
        var context = new DefaultHttpContext();

        context.Request.QueryString = new QueryString(
            $"?uar={RefreshToken}&refreshToken={RefreshToken}");

        CreateSut(CreateCookieDelivery())
            .Resolve(context)
            .Should().BeNull();

        CreateSut(CreateHeaderDelivery())
            .Resolve(context)
            .Should().BeNull();
    }

    private static RefreshTokenResolver CreateSut(EffectiveSurrogateTransport refreshDelivery, UAuthMode mode = UAuthMode.Hybrid)
    {
        var response = new EffectiveAuthResponse(
            EffectiveSurrogateTransport.Disabled(SurrogateKind.SessionId),
            EffectiveSurrogateTransport.Disabled(SurrogateKind.AccessToken),
            refreshDelivery,
            EffectiveRedirectResponse.Disabled);

        var flow = AuthFlowTestFactory.CreateLogin(
            isAuthenticated: true,
            response: response,
            mode: mode);

        var accessor = new Mock<IAuthFlowContextAccessor>();

        accessor
            .SetupGet(x => x.Current)
            .Returns(flow);

        return new RefreshTokenResolver(accessor.Object);
    }

    private static EffectiveSurrogateTransport CreateCookieDelivery(string name = "uar")
    {
        return new EffectiveSurrogateTransport(
            SurrogateKind.RefreshToken,
            TokenFormat.Opaque,
            SurrogateTransport.Cookie,
            cookie: new UAuthCookieOptions
            {
                Name = name
            });
    }

    private static EffectiveSurrogateTransport CreateHeaderDelivery(string name = "uar", HeaderValueFormat format = HeaderValueFormat.Bearer)
    {
        return new EffectiveSurrogateTransport(
            SurrogateKind.RefreshToken,
            TokenFormat.Opaque,
            SurrogateTransport.Header,
            name: name,
            headerFormat: format);
    }
}
