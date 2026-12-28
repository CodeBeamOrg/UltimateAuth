using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;

namespace CodeBeam.UltimateAuth.Tests.Unit.Helpers;

public sealed class AuthFlowTestFactoryTests
{
    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public void ModeProfileActorAndResponseCanBeChosenIndependently(UAuthMode mode)
    {
        var actor = UserKey.New();
        var transport = new EffectiveSurrogateTransport(
            SurrogateKind.AccessToken, TokenFormat.Opaque, SurrogateTransport.Header, "X-Test-Access");
        var response = new EffectiveAuthResponse(
            EffectiveSurrogateTransport.Disabled(SurrogateKind.SessionId),
            transport,
            EffectiveSurrogateTransport.Disabled(SurrogateKind.RefreshToken),
            EffectiveRedirectResponse.Disabled);

        var flow = AuthFlowTestFactory.CreateLogin(
            isAuthenticated: true,
            mode: mode,
            applicationProfile: UAuthApplicationProfile.Api,
            userKey: actor,
            response: response);

        Assert.Equal(mode, flow.EffectiveMode);
        Assert.Equal(UAuthApplicationProfile.Api, flow.ApplicationProfile);
        Assert.Equal(actor, flow.UserKey);
        Assert.Same(response, flow.Response);
        Assert.Null(flow.Session);
    }

    [Fact]
    public void AnonymousAndSuccessfulSyntheticLoginsKeepDifferentActorDefaults()
    {
        var anonymous = AuthFlowTestFactory.AnonymousLogin();
        var authenticated = AuthFlowTestFactory.LoginSuccess();

        Assert.False(anonymous.IsAuthenticated);
        Assert.Null(anonymous.UserKey);
        Assert.True(authenticated.IsAuthenticated);
        Assert.NotNull(authenticated.UserKey);
        Assert.Equal(UAuthMode.PureOpaque, anonymous.EffectiveMode);
        Assert.Equal(UAuthApplicationProfile.BlazorServer, authenticated.ApplicationProfile);
        Assert.Equal(SurrogateTransport.None, authenticated.Response.SessionIdTransport.Mode);
        Assert.Equal(SurrogateTransport.None, authenticated.Response.AccessTokenTransport.Mode);
        Assert.Equal(SurrogateTransport.None, authenticated.Response.RefreshTokenTransport.Mode);
    }
}
