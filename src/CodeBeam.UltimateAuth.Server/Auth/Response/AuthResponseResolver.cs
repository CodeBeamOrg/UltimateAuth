using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Options;
using Microsoft.Net.Http.Headers;

namespace CodeBeam.UltimateAuth.Server.Auth;

internal sealed class AuthResponseResolver : IAuthResponseResolver
{
    public EffectiveAuthResponse Resolve(
        UAuthMode effectiveMode,
        AuthFlowType flowType,
        UAuthApplicationProfile applicationProfile,
        EffectiveUAuthServerOptions effectiveOptions)
    {
        var options = effectiveOptions.Options;

        var redirect = flowType switch
        {
            AuthFlowType.Login or AuthFlowType.Reauthentication
                => EffectiveRedirectResponse.FromLogin(options.Redirect.Login),

            AuthFlowType.Logout
                => EffectiveRedirectResponse.FromLogout(options.Redirect.Logout),

            _ => EffectiveRedirectResponse.Disabled
        };

        return ResolveCore(effectiveMode, applicationProfile, effectiveOptions, redirect);
    }

    public EffectiveAuthResponse ResolveForAuthentication(UAuthMode effectiveMode, UAuthApplicationProfile applicationProfile, EffectiveUAuthServerOptions effectiveOptions)
        => ResolveCore(effectiveMode, applicationProfile, effectiveOptions, EffectiveRedirectResponse.Disabled);

    private static EffectiveAuthResponse ResolveCore(
        UAuthMode effectiveMode,
        UAuthApplicationProfile applicationProfile,
        EffectiveUAuthServerOptions effectiveOptions,
        EffectiveRedirectResponse redirect)
    {
        var options = effectiveOptions.Options;

        var response = new EffectiveAuthResponse(
            ResolveTransport(SurrogateKind.SessionId, effectiveMode, applicationProfile, options),
            ResolveTransport(SurrogateKind.AccessToken, effectiveMode, applicationProfile, options),
            ResolveTransport(SurrogateKind.RefreshToken, effectiveMode, applicationProfile, options),
            redirect);

        SurrogateTransportCollisionValidator.Validate(response);

        return response;
    }

    private static EffectiveSurrogateTransport ResolveTransport(SurrogateKind kind, UAuthMode effectiveMode, UAuthApplicationProfile applicationProfile, UAuthServerOptions server)
    {
        var configured = kind switch
        {
            SurrogateKind.SessionId
                => server.Transport.SessionId,

            SurrogateKind.AccessToken
                => server.Transport.AccessToken,

            SurrogateKind.RefreshToken
                => server.Transport.RefreshToken,

            _ => throw new ArgumentOutOfRangeException(nameof(kind))
        };

        var tokenFormat = effectiveMode.GetTokenFormat(kind);

        if (tokenFormat is null)
        {
            if (configured.Mode is not null && configured.Mode != SurrogateTransport.None)
            {
                throw new InvalidOperationException($"Surrogate '{kind}' is not available in the selected authentication mode.");
            }

            return EffectiveSurrogateTransport.Disabled(kind);
        }

        var mode = configured.Mode
            ?? server.Transport.Default
            ?? GetDefaultTransport(kind, applicationProfile);

        if (!Enum.IsDefined(mode))
        {
            throw new InvalidOperationException($"Invalid transport '{mode}' for surrogate '{kind}'.");
        }

        if (mode == SurrogateTransport.None)
        {
            throw new InvalidOperationException($"Surrogate '{kind}' is required by the selected authentication mode and cannot have transport None.");
        }

        if (mode == SurrogateTransport.Body)
        {
            throw new NotSupportedException($"Body transport is not supported for '{kind}'.");
        }

        var cookie = mode == SurrogateTransport.Cookie
            ? GetCookieOptions(kind, server)
            : null;

        if (cookie is not null)
        {
            ValidateCookieName(cookie, kind);
        }

        var headerName = configured.HeaderName ?? GetDefaultHeaderName(kind);

        var headerFormat = configured.HeaderFormat ?? HeaderValueFormat.Bearer;

        var requestHeaderName = kind == SurrogateKind.AccessToken
            ? "Authorization"
            : headerName;

        var requestHeaderFormat = kind == SurrogateKind.AccessToken
            ? HeaderValueFormat.Bearer
            : headerFormat;

        return new EffectiveSurrogateTransport(
            kind,
            tokenFormat.Value,
            mode,
            headerName,
            headerFormat,
            cookie,
            requestHeaderName,
            requestHeaderFormat);
    }

    private static SurrogateTransport GetDefaultTransport(SurrogateKind kind, UAuthApplicationProfile applicationProfile)
    {
        if (applicationProfile == UAuthApplicationProfile.Maui)
            return SurrogateTransport.Header;

        return kind switch
        {
            SurrogateKind.SessionId => SurrogateTransport.Cookie,
            SurrogateKind.AccessToken => SurrogateTransport.Header,
            SurrogateKind.RefreshToken => SurrogateTransport.Cookie,

            _ => throw new ArgumentOutOfRangeException(nameof(kind))
        };
    }

    private static UAuthCookieOptions GetCookieOptions(SurrogateKind kind, UAuthServerOptions server)
        => kind switch
        {
            SurrogateKind.SessionId => server.Cookie.Session,
            SurrogateKind.AccessToken => server.Cookie.AccessToken,
            SurrogateKind.RefreshToken => server.Cookie.RefreshToken,

            _ => throw new ArgumentOutOfRangeException(nameof(kind))
        };

    private static string GetDefaultHeaderName(SurrogateKind kind)
        => kind switch
        {
            SurrogateKind.SessionId => UAuthConstants.Headers.SessionId,
            SurrogateKind.AccessToken => UAuthConstants.Headers.AccessToken,
            SurrogateKind.RefreshToken => UAuthConstants.Headers.RefreshToken,

            _ => throw new ArgumentOutOfRangeException(nameof(kind))
        };

    private static void ValidateCookieName(UAuthCookieOptions cookie, SurrogateKind kind)
    {
        try
        {
            _ = new SetCookieHeaderValue(
                cookie.Name, "validation").ToString();
        }
        catch (ArgumentException ex)
        {
            throw new InvalidOperationException(
                $"Invalid cookie name '{cookie.Name}' " +
                $"for surrogate '{kind}'.", ex);
        }
    }
}
