using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Server.Options;

// TODO: Check this class that it must not prevent the user from setting their own defaults. It should only set defaults for properties that are not set by the user.
internal static class ConfigureDefaults
{
    internal static void ApplyModeDefaults(UAuthMode effectiveMode, UAuthServerOptions options)
    {
        switch (effectiveMode)
        {
            case UAuthMode.PureOpaque:
                ApplyPureOpaqueDefaults(options);
                break;

            case UAuthMode.Hybrid:
                ApplyHybridDefaults(options);
                break;

            case UAuthMode.SemiHybrid:
                ApplySemiHybridDefaults(options);
                break;

            case UAuthMode.PureJwt:
                ApplyPureJwtDefaults(options);
                break;

            default:
                throw new InvalidOperationException($"Unsupported UAuthMode: {effectiveMode}");
        }
    }

    private static void ApplyPureOpaqueDefaults(UAuthServerOptions options)
    {
        var session = options.Session;
        var token = options.Token;
        var cookie = options.Cookie;

        session.IdleTimeout ??= TimeSpan.FromDays(7);
        session.TouchInterval ??= TimeSpan.FromDays(1);
        session.MaxLifetime ??= null;

        token.IssueRefreshToken = false;

        cookie.Session.Lifetime.IdleBuffer = TimeSpan.FromDays(2);
    }

    private static void ApplyHybridDefaults(UAuthServerOptions options)
    {
        var session = options.Session;
        var token = options.Token;
        var cookie = options.Cookie;

        cookie.Session.Lifetime.IdleBuffer = TimeSpan.FromMinutes(5);
        cookie.RefreshToken.Lifetime.IdleBuffer = TimeSpan.FromMinutes(5);
    }

    private static void ApplySemiHybridDefaults(UAuthServerOptions options)
    {
        var session = options.Session;
        var token = options.Token;
        var cookie = options.Cookie;

        token.IssueRefreshToken = true;

        cookie.AccessToken.Lifetime.IdleBuffer = TimeSpan.FromMinutes(5);
        cookie.RefreshToken.Lifetime.IdleBuffer = TimeSpan.FromMinutes(5);
    }

    private static void ApplyPureJwtDefaults(UAuthServerOptions options)
    {
        var session = options.Session;
        var token = options.Token;
        var cookie = options.Cookie;

        session.TouchInterval = null;

        token.IssueRefreshToken = true;

        cookie.AccessToken.Lifetime.IdleBuffer = TimeSpan.FromMinutes(5);
        cookie.RefreshToken.Lifetime.IdleBuffer = TimeSpan.FromMinutes(5);
    }
}
