using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.Client.Infrastructure;

/// <summary>
/// Represents the identity binding carried by an access JWT.
///
/// This type is used for client-side authentication continuity, not cryptographic token validation or authorization.
/// </summary>
internal sealed record UAuthJwtIdentity(string Subject, string Tenant, string Issuer, string DeviceId, string? SessionId)
{
    public static bool TryRead(AccessToken token, out UAuthJwtIdentity? identity)
    {
        identity = null;

        if (token.Format != TokenFormat.Jwt || string.IsNullOrWhiteSpace(token.Token))
        {
            return false;
        }

        var segments = token.Token.Split('.');

        if (segments.Length != 3)
        {
            return false;
        }

        try
        {
            var payload = segments[1]
                .Replace('-', '+')
                .Replace('_', '/');

            payload = (payload.Length % 4) switch
            {
                0 => payload,
                2 => payload + "==",
                3 => payload + "=",
                _ => throw new FormatException("Invalid JWT payload encoding.")
            };

            using var document = JsonDocument.Parse(Convert.FromBase64String(payload));

            var root = document.RootElement;

            if (root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            if (!TryReadClaim(root, "sub", out var subject) ||
                !TryReadClaim(root, "tenant", out var tenant) ||
                !TryReadClaim(root, "iss", out var issuer) ||
                !TryReadClaim(root, "device_id", out var deviceId) ||
                !TryReadClaim(root, "sid", out var sessionId))
            {
                return false;
            }

            if (string.IsNullOrWhiteSpace(subject) ||
                string.IsNullOrWhiteSpace(tenant) ||
                string.IsNullOrWhiteSpace(issuer) ||
                string.IsNullOrWhiteSpace(deviceId))
            {
                return false;
            }

            identity = new UAuthJwtIdentity(subject, tenant, issuer, deviceId, sessionId);

            return true;
        }
        catch (FormatException)
        {
            return false;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool TryReadClaim(JsonElement root, string name, out string? value)
    {
        value = null;

        var found = false;

        foreach (var property in root.EnumerateObject())
        {
            if (!property.NameEquals(name))
            {
                continue;
            }

            // Reject ambiguous or malformed identity claims.
            if (found || property.Value.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            value = property.Value.GetString();

            if (string.IsNullOrWhiteSpace(value))
            {
                return false;
            }

            found = true;
        }

        return true;
    }
}
