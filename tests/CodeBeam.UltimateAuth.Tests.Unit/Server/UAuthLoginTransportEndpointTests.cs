using System.Text.Json;
using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Endpoints;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.AspNetCore.Http;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class UAuthLoginTransportEndpointTests
{
    [Theory]
    [InlineData(SurrogateTransport.Cookie, SurrogateTransport.None, true, true, false)]
    [InlineData(SurrogateTransport.Cookie, SurrogateTransport.Header, true, false, true)]
    [InlineData(SurrogateTransport.Header, SurrogateTransport.None, false, false, false)]
    [InlineData(SurrogateTransport.Header, SurrogateTransport.Header, false, false, true)]
    public void Get_ReportsEffectiveTransportCapabilities(SurrogateTransport session, SurrogateTransport access, bool supported, bool navigationSupported, bool accessTokenInHeader)
    {
        var response = new EffectiveAuthResponse(
            Delivery(SurrogateKind.SessionId, session),
            Delivery(SurrogateKind.AccessToken, access),
            EffectiveSurrogateTransport.Disabled(SurrogateKind.RefreshToken),
            EffectiveRedirectResponse.Disabled);

        var flow = AuthFlowTestFactory.CreateLogin(isAuthenticated: true, response: response);

        var accessor = new Mock<IAuthFlowContextAccessor>();
        accessor.SetupGet(x => x.Current).Returns(flow);

        var context = new DefaultHttpContext();

        var result = UAuthLoginTransportEndpoint.Get(context, accessor.Object);

        ((IStatusCodeHttpResult)result).StatusCode.Should().Be(StatusCodes.Status200OK);

        context.Response.Headers.CacheControl.ToString().Should().Be("no-store");

        var json = JsonSerializer.SerializeToElement(((IValueHttpResult)result).Value, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        json.GetProperty("supported").GetBoolean().Should().Be(supported);
        json.GetProperty("navigationSupported").GetBoolean().Should().Be(navigationSupported);
        json.GetProperty("accessTokenInHeader").GetBoolean().Should().Be(accessTokenInHeader);
    }

    private static EffectiveSurrogateTransport Delivery(SurrogateKind kind,SurrogateTransport mode)
    {
        if (mode == SurrogateTransport.None)
            return EffectiveSurrogateTransport.Disabled(kind);

        return new EffectiveSurrogateTransport(
            kind,
            kind == SurrogateKind.AccessToken
                ? TokenFormat.Jwt
                : TokenFormat.Opaque,
            mode);
    }
}
