using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Errors;
using CodeBeam.UltimateAuth.Client.Events;
using CodeBeam.UltimateAuth.Core.Contracts;
using System.Globalization;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.Client.Infrastructure;

/// <summary>Processes successful login responses and applies their effects to scoped client state.</summary>
public static class UAuthLoginCompletion
{
    /// <summary>Applies the access token delivery outcome and publishes a login success event that requests authentication state validation.</summary>
    /// <param name="response">The login endpoint's transport response.</param>
    /// <param name="accessTokenRequired">Whether successful login requires an access token in the response.</param>
    /// <param name="tokenStore">The scoped store for the delivered access token.</param>
    /// <param name="events">The publisher for the login success event.</param>
    /// <remarks>A successful cookie-only login clears the previously stored access token.</remarks>
    /// <exception cref="ArgumentNullException"><paramref name="response"/> is <see langword="null"/>.</exception>
    /// <exception cref="UAuthProtocolException">Login failed, a required token is absent, the token metadata is invalid, or the delivered token has expired.</exception>
    public static async Task CompleteAsync(UAuthTransportResult response, bool accessTokenRequired, IUAuthTokenStore tokenStore, IUAuthClientEvents events)
    {
        ArgumentNullException.ThrowIfNull(response);

        if (!response.Ok || response.Status is < 200 or >= 300)
        {
            throw new UAuthProtocolException("Cannot complete an unsuccessful login.");
        }

        var token = ReadAccessToken(response);

        if (accessTokenRequired && token is null)
        {
            tokenStore.Clear();

            throw new UAuthProtocolException("Login succeeded but the required access token was not returned.");
        }

        if (token is not null && token.IsExpired(DateTimeOffset.UtcNow))
        {
            tokenStore.Clear();

            throw new UAuthProtocolException("Server returned an expired access token.");
        }

        // A cookie-only login must not retain a token belonging to a previous authenticated user.
        if (token is null)
            tokenStore.Clear();
        else
            tokenStore.Replace(token);

        await events.PublishAsync(new UAuthStateEventArgsEmpty(UAuthStateEvent.LoginSucceeded, UAuthStateEventHandlingMode.Validate));
    }

    /// <summary>Reads the redirect URL from the login response body.</summary>
    /// <param name="response">The login endpoint's transport response.</param>
    /// <returns>The redirect URL string, or <see langword="null"/> when no string redirect URL was supplied.</returns>
    /// <remarks>The returned string must be validated before it is used as a navigation destination.</remarks>
    public static string? GetRedirectUrl(UAuthTransportResult response)
    {
        if (response.Body is not { } body ||
            body.ValueKind != JsonValueKind.Object ||
            !body.TryGetProperty("redirectUrl", out var redirect) ||
            redirect.ValueKind != JsonValueKind.String)
        {
            return null;
        }

        return redirect.GetString();
    }

    /// <summary>Reads the access token and its delivery metadata from the response.</summary>
    /// <param name="response">The response that may carry an access token.</param>
    /// <returns>The access token with its format and expiry, or <see langword="null"/> when the response carries no token.</returns>
    /// <remarks>This method parses the response metadata. Authentication validation remains the responsibility of the trusted server.</remarks>
    /// <exception cref="UAuthProtocolException">The token value or its expiration, format, or header metadata is invalid.</exception>
    public static AccessToken? ReadAccessToken(UAuthTransportResult response)
    {
        if (string.IsNullOrWhiteSpace(response.AccessToken))
            return null;

        if (string.IsNullOrWhiteSpace(response.AccessTokenExpiresAt) ||
            !DateTimeOffset.TryParse(response.AccessTokenExpiresAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var expiresAt))
        {
            throw new UAuthProtocolException("Access token expiration metadata is invalid.");
        }

        var format = response.AccessTokenFormat?.ToLowerInvariant() switch
        {
            "jwt" => TokenFormat.Jwt,
            "opaque" => TokenFormat.Opaque,
            _ => throw new UAuthProtocolException("Access token format metadata is invalid.")
        };

        var token = response.AccessToken;

        switch (response.AccessTokenHeaderFormat?.ToLowerInvariant())
        {
            case "bearer":
                if (!token.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                {
                    throw new UAuthProtocolException("Invalid Bearer access token header.");
                }

                token = token["Bearer ".Length..];
                break;

            case "raw":
                break;

            default:
                throw new UAuthProtocolException("Access token header format metadata is invalid.");
        }

        if (string.IsNullOrWhiteSpace(token) || token.Contains('\r') || token.Contains('\n'))
        {
            throw new UAuthProtocolException("Invalid access token value.");
        }

        return new AccessToken
        {
            Token = token,
            Format = format,
            ExpiresAt = expiresAt
        };
    }
}
