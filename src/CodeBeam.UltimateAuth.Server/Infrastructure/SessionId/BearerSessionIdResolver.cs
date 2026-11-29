using CodeBeam.UltimateAuth.Core.Domain;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

public sealed class BearerSessionIdResolver : IInnerSessionIdResolver
{
    public string Name => "bearer";

    public AuthSessionId? Resolve(HttpContext context)
    {
        var header = context.Request.Headers.Authorization.ToString();

        if (string.IsNullOrWhiteSpace(header))
            return null;

        const string prefix = "Bearer ";

        if (!header.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var raw = header[prefix.Length..].Trim();

        if (string.IsNullOrWhiteSpace(raw))
            return null;

        // UltimateAuth session IDs use Base64Url encoding.
        // JWT access tokens are not session credentials.
        if (raw.Contains('.'))
            return null;

        return AuthSessionId.TryCreate(raw, out var sessionId)
            ? sessionId
            : null;
    }
}
