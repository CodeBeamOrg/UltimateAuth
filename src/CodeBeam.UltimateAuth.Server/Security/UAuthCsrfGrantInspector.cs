using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;

namespace CodeBeam.UltimateAuth.Server.Security;

internal static class UAuthCsrfGrantInspector
{
    public static bool UsesAuthenticationCookie(EffectiveAuthResponse response)
    {
        return response.SessionIdDelivery.Mode == GrantDeliveryMode.Cookie
            || response.AccessTokenDelivery.Mode == GrantDeliveryMode.Cookie
            || response.RefreshTokenDelivery.Mode == GrantDeliveryMode.Cookie;
    }
}
