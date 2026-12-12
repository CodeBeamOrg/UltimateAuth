using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Security;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class UAuthCsrfSurrogateInspectorTests
{
    public static TheoryData<SurrogateTransport, SurrogateTransport, SurrogateTransport, bool> DeliveryCombinations
    {
        get
        {
            var data = new TheoryData<SurrogateTransport, SurrogateTransport, SurrogateTransport, bool>();

            var modes = new[]
            {
                SurrogateTransport.None,
                SurrogateTransport.Header,
                SurrogateTransport.Cookie
            };

            foreach (var session in modes)
                foreach (var access in modes)
                    foreach (var refresh in modes)
                    {
                        var expected =
                            session == SurrogateTransport.Cookie ||
                            access == SurrogateTransport.Cookie ||
                            refresh == SurrogateTransport.Cookie;

                        data.Add(session, access, refresh, expected);
                    }

            return data;
        }
    }

    [Theory]
    [MemberData(nameof(DeliveryCombinations))]
    public void UsesAuthenticationCookie_ShouldReturnExpectedResult(
        SurrogateTransport sessionMode,
        SurrogateTransport accessMode,
        SurrogateTransport refreshMode,
        bool expected)
    {
        var response = new EffectiveAuthResponse(
            new EffectiveSurrogateTransport(
                SurrogateKind.SessionId,
                TokenFormat.Opaque,
                sessionMode),
            new EffectiveSurrogateTransport(
                SurrogateKind.AccessToken,
                TokenFormat.Jwt,
                accessMode),
            new EffectiveSurrogateTransport(
                SurrogateKind.RefreshToken,
                TokenFormat.Opaque,
                refreshMode),
            EffectiveRedirectResponse.Disabled);

        UAuthCsrfSurrogateInspector
            .UsesAuthenticationCookie(response)
            .Should().Be(expected);
    }
}
