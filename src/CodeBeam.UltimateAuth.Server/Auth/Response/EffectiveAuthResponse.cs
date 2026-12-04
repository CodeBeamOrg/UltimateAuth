using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Server.Auth;

public sealed class EffectiveAuthResponse
{
    public EffectiveSurrogateTransport SessionIdTransport { get; }
    public EffectiveSurrogateTransport AccessTokenTransport { get; }
    public EffectiveSurrogateTransport RefreshTokenTransport { get; }
    public EffectiveRedirectResponse Redirect { get; }

    public EffectiveAuthResponse(
        EffectiveSurrogateTransport sessionIdTransport,
        EffectiveSurrogateTransport accessTokenTransport,
        EffectiveSurrogateTransport refreshTokenTransport,
        EffectiveRedirectResponse redirect)
    {
        SessionIdTransport = sessionIdTransport;
        AccessTokenTransport = accessTokenTransport;
        RefreshTokenTransport = refreshTokenTransport;
        Redirect = redirect;
    }

    public EffectiveSurrogateTransport GetTransport(SurrogateKind kind)
    => kind switch
    {
        SurrogateKind.SessionId => SessionIdTransport,
        SurrogateKind.AccessToken => AccessTokenTransport,
        SurrogateKind.RefreshToken => RefreshTokenTransport,

        _ => throw new ArgumentOutOfRangeException(nameof(kind))
    };
}
