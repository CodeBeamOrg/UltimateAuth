using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Options;

namespace CodeBeam.UltimateAuth.Server.ResourceApi;

internal static class ResourceSurrogateTransportFactory
{
    public static EffectiveSurrogateTransport CreatePrimary(UAuthMode mode, UAuthResourceAuthOptions options)
        => Create(mode, mode.GetPrimarySurrogateKind(), options);

    public static EffectiveSurrogateTransport CreateSessionId(UAuthResourceAuthOptions options)
        => CreateTransport(SurrogateKind.SessionId, TokenFormat.Opaque, options.SessionId);

    public static EffectiveSurrogateTransport CreateAccessToken(UAuthMode mode, UAuthResourceAuthOptions options)
        => Create(mode, SurrogateKind.AccessToken, options);

    public static EffectiveSurrogateTransport Create(UAuthMode mode, SurrogateKind kind, UAuthResourceAuthOptions options)
    {
        var format = mode.GetTokenFormat(kind)
            ?? throw new InvalidOperationException($"Surrogate '{kind}' is not supported by mode '{mode}'.");

        var configured = kind switch
        {
            SurrogateKind.SessionId => options.SessionId,
            SurrogateKind.AccessToken => options.AccessToken,

            _ => throw new InvalidOperationException($"Resource APIs do not accept '{kind}' surrogates.")
        };

        return CreateTransport(kind, format, configured);
    }

    private static EffectiveSurrogateTransport CreateTransport(SurrogateKind kind, TokenFormat format, UAuthResourceSurrogateTransportOptions configured)
    {
        return configured.Mode switch
        {
            SurrogateTransport.Cookie => new EffectiveSurrogateTransport(
                kind,
                format,
                SurrogateTransport.Cookie,
                cookie: new UAuthCookieOptions
                {
                    Name = configured.CookieName
                }),

            SurrogateTransport.Header => new EffectiveSurrogateTransport(
                kind,
                format,
                SurrogateTransport.Header,
                name: configured.HeaderName,
                headerFormat: configured.HeaderFormat),

            _ => throw new InvalidOperationException($"Unsupported Resource API transport '{configured.Mode}' for '{kind}'.")
        };
    }
}
