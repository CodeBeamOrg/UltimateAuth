using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Security;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class UAuthCsrfGrantInspectorTests
{
    public static TheoryData<GrantDeliveryMode, GrantDeliveryMode, GrantDeliveryMode, bool> DeliveryCombinations
    {
        get
        {
            var data = new TheoryData<GrantDeliveryMode, GrantDeliveryMode, GrantDeliveryMode, bool>();

            var modes = new[]
            {
                GrantDeliveryMode.None,
                GrantDeliveryMode.Header,
                GrantDeliveryMode.Cookie
            };

            foreach (var session in modes)
                foreach (var access in modes)
                    foreach (var refresh in modes)
                    {
                        var expected =
                            session == GrantDeliveryMode.Cookie ||
                            access == GrantDeliveryMode.Cookie ||
                            refresh == GrantDeliveryMode.Cookie;

                        data.Add(session, access, refresh, expected);
                    }

            return data;
        }
    }

    [Theory]
    [MemberData(nameof(DeliveryCombinations))]
    public void UsesAuthenticationCookie_ShouldReturnExpectedResult(
        GrantDeliveryMode sessionMode,
        GrantDeliveryMode accessMode,
        GrantDeliveryMode refreshMode,
        bool expected)
    {
        var response = new EffectiveAuthResponse(
            new EffectiveGrantDelivery(
                GrantKind.Session,
                TokenFormat.Opaque,
                sessionMode),
            new EffectiveGrantDelivery(
                GrantKind.AccessToken,
                TokenFormat.Jwt,
                accessMode),
            new EffectiveGrantDelivery(
                GrantKind.RefreshToken,
                TokenFormat.Opaque,
                refreshMode),
            EffectiveRedirectResponse.Disabled);

        UAuthCsrfGrantInspector
            .UsesAuthenticationCookie(response)
            .Should().Be(expected);
    }
}
