using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Auth;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

internal static class GrantCredentialReader
{
    public static string? Read(HttpContext context, EffectiveGrantDelivery delivery)
    {
        return delivery.Mode switch
        {
            GrantDeliveryMode.Cookie =>
                ReadCookie(context, delivery.Cookie?.Name),

            GrantDeliveryMode.Header =>
                ReadHeader(context, delivery.RequestHeaderName, delivery.RequestHeaderFormat),

            _ => null
        };
    }

    public static string? ReadCookie(HttpContext context, string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
            return null;

        if (!context.Request.Cookies.TryGetValue(name, out var value))
        {
            return null;
        }

        return Normalize(value);
    }

    public static string? ReadHeader(HttpContext context, string? name, HeaderTokenFormat format)
    {
        if (string.IsNullOrWhiteSpace(name))
            return null;

        if (!context.Request.Headers.TryGetValue(name, out var values))
        {
            return null;
        }

        // Credentials must never be combined from multiple header values.
        if (values.Count != 1)
            return null;

        var value = values[0]?.Trim();

        if (string.IsNullOrWhiteSpace(value))
            return null;

        switch (format)
        {
            case HeaderTokenFormat.Bearer:
                const string prefix = "Bearer ";

                if (!value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    return null;
                }

                value = value[prefix.Length..];
                break;

            case HeaderTokenFormat.Raw:
                break;

            default:
                return null;
        }

        return Normalize(value);
    }

    private static string? Normalize(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;

        value = value.Trim();

        foreach (var character in value)
        {
            if (char.IsWhiteSpace(character) ||
                char.IsControl(character) ||
                character == ',')
            {
                return null;
            }
        }

        return value;
    }
}
