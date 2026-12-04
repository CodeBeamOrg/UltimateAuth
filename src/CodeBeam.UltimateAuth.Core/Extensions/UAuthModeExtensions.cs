using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Core.Extensions;

public static class UAuthModeExtensions
{
    public static SurrogateKind GetPrimarySurrogateKind(this UAuthMode mode)
        => mode switch
        {
            UAuthMode.PureOpaque or UAuthMode.Hybrid
                => SurrogateKind.SessionId,

            UAuthMode.SemiHybrid or UAuthMode.PureJwt
                => SurrogateKind.AccessToken,

            _ => throw UnsupportedMode(mode)
        };

    public static bool SupportsSessionLineage(this UAuthMode mode)
        => mode switch
        {
            UAuthMode.PureOpaque or
            UAuthMode.Hybrid or
            UAuthMode.SemiHybrid => true,

            UAuthMode.PureJwt => false,

            _ => throw UnsupportedMode(mode)
        };

    public static bool UsesSessionIdForAuthentication(this UAuthMode mode)
        => mode.GetPrimarySurrogateKind() == SurrogateKind.SessionId;

    public static bool SupportsAccessToken(this UAuthMode mode)
        => mode switch
        {
            UAuthMode.PureOpaque => false,

            UAuthMode.Hybrid or
            UAuthMode.SemiHybrid or
            UAuthMode.PureJwt => true,

            _ => throw UnsupportedMode(mode)
        };

    public static bool SupportsRefreshToken(this UAuthMode mode)
        => mode switch
        {
            UAuthMode.PureOpaque => false,

            UAuthMode.Hybrid or
            UAuthMode.SemiHybrid or
            UAuthMode.PureJwt => true,

            _ => throw UnsupportedMode(mode)
        };

    public static TokenFormat? GetAccessTokenFormat(this UAuthMode mode)
        => mode switch
        {
            UAuthMode.PureOpaque => null,

            UAuthMode.Hybrid => TokenFormat.Opaque,

            UAuthMode.SemiHybrid or
            UAuthMode.PureJwt => TokenFormat.Jwt,

            _ => throw UnsupportedMode(mode)
        };

    public static bool SupportsSurrogate(this UAuthMode mode, SurrogateKind kind)
        => kind switch
        {
            SurrogateKind.SessionId
                => mode.UsesSessionIdForAuthentication(),

            SurrogateKind.AccessToken
                => mode.SupportsAccessToken(),

            SurrogateKind.RefreshToken
                => mode.SupportsRefreshToken(),

            _ => throw new ArgumentOutOfRangeException(
                nameof(kind), kind, "Unsupported surrogate kind.")
        };

    public static TokenFormat? GetTokenFormat(this UAuthMode mode, SurrogateKind kind)
    {
        if (!mode.SupportsSurrogate(kind))
            return null;

        return kind switch
        {
            SurrogateKind.SessionId => TokenFormat.Opaque,
            SurrogateKind.AccessToken => mode.GetAccessTokenFormat(),
            SurrogateKind.RefreshToken => TokenFormat.Opaque,

            _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "Unsupported surrogate kind.")
        };
    }

    private static ArgumentOutOfRangeException UnsupportedMode(UAuthMode mode)
        => new(nameof(mode), mode, "Unsupported authentication mode.");
}
