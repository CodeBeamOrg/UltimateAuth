using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

internal static class SurrogateReader
{
    public static string? Read(HttpContext context, EffectiveSurrogateTransport delivery)
    {
        return delivery.Mode switch
        {
            SurrogateTransport.Cookie =>
                ReadCookie(context, delivery.Cookie?.Name),

            SurrogateTransport.Header =>
                ReadHeader(context, delivery.RequestHeaderName, delivery.RequestHeaderFormat),

            _ => null
        };
    }

    public static string? ReadCookie(HttpContext context, string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
            return null;

        if (!context.Request.Cookies.TryGetValue(name, out var value))
            return null;

        if (HasDuplicateCookie(context, name))
            return null;

        return Normalize(value);
    }

    public static string? ReadHeader(HttpContext context, string? name, HeaderValueFormat format)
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
            case HeaderValueFormat.Bearer:
                const string prefix = "Bearer ";

                if (!value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    return null;
                }

                value = value[prefix.Length..];
                break;

            case HeaderValueFormat.Raw:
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

    private static bool HasDuplicateCookie(HttpContext context, string name)
    {
        var count = 0;

        foreach (var header in context.Request.Headers.Cookie)
        {
            if (string.IsNullOrWhiteSpace(header))
                continue;

            foreach (var segment in header.Split(';'))
            {
                var separator = segment.IndexOf('=');

                if (separator < 0)
                    continue;

                var cookieName = segment.AsSpan(0, separator).Trim();

                if (!cookieName.Equals(name.AsSpan(), StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (++count > 1)
                    return true;
            }
        }

        return false;
    }
}
