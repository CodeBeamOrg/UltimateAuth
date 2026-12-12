using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;

namespace CodeBeam.UltimateAuth.Server.Security;

internal static class UAuthCsrfSurrogateInspector
{
    public static bool UsesAuthenticationCookie(EffectiveAuthResponse response)
    {
        return response.SessionIdTransport.Mode == SurrogateTransport.Cookie
            || response.AccessTokenTransport.Mode == SurrogateTransport.Cookie
            || response.RefreshTokenTransport.Mode == SurrogateTransport.Cookie;
    }
}
