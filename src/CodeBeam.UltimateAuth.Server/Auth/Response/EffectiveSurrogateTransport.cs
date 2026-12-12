using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Options;

namespace CodeBeam.UltimateAuth.Server.Auth;

public sealed class EffectiveSurrogateTransport
{
    public SurrogateKind Kind { get; }
    public TokenFormat TokenFormat { get; }
    public SurrogateTransport Mode { get; }

    public string? Name { get; }
    public HeaderValueFormat HeaderFormat { get; }

    public string? RequestHeaderName { get; }
    public HeaderValueFormat RequestHeaderFormat { get; }

    public UAuthCookieOptions? Cookie { get; }

    public EffectiveSurrogateTransport(
        SurrogateKind kind,
        TokenFormat tokenFormat,
        SurrogateTransport mode,
        string? name = null,
        HeaderValueFormat headerFormat = HeaderValueFormat.Bearer,
        UAuthCookieOptions? cookie = null,
        string? requestHeaderName = null,
        HeaderValueFormat? requestHeaderFormat = null)
    {
        Kind = kind;
        TokenFormat = tokenFormat;
        Mode = mode;

        Name = name;
        HeaderFormat = headerFormat;

        RequestHeaderName = requestHeaderName ?? name;
        RequestHeaderFormat = requestHeaderFormat ?? headerFormat;

        Cookie = cookie;
    }

    public static EffectiveSurrogateTransport Disabled(SurrogateKind kind)
        => new(kind, TokenFormat.Opaque, SurrogateTransport.None);
}
