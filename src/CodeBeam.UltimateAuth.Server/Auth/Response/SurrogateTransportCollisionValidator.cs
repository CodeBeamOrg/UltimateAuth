using CodeBeam.UltimateAuth.Server.Domain;

namespace CodeBeam.UltimateAuth.Server.Auth;

// TODO: Support collision detection with externally configured authentication schemes and reserved transport names.
internal static class SurrogateTransportCollisionValidator
{
    public static void Validate(EffectiveAuthResponse response)
    {
        var transports = new[]
        {
            response.SessionIdTransport,
            response.AccessTokenTransport,
            response.RefreshTokenTransport
        };

        ValidateNames(transports, SurrogateTransport.Cookie, transport => transport.Cookie?.Name, "cookie");
        ValidateNames(transports, SurrogateTransport.Header, transport => transport.Name, "response header");
        ValidateNames(transports, SurrogateTransport.Header, transport => transport.RequestHeaderName, "request header");
    }

    private static void ValidateNames(
        IEnumerable<EffectiveSurrogateTransport> transports,
        SurrogateTransport mode,
        Func<EffectiveSurrogateTransport, string?> nameSelector,
        string source)
    {
        var names = new Dictionary<string, EffectiveSurrogateTransport>(StringComparer.OrdinalIgnoreCase);

        foreach (var transport in transports)
        {
            if (transport.Mode != mode)
                continue;

            var name = nameSelector(transport);

            if (string.IsNullOrWhiteSpace(name))
            {
                throw new InvalidOperationException($"Surrogate '{transport.Kind}' requires a valid {source} name.");
            }

            if (names.TryGetValue(name, out var existing))
            {
                throw new InvalidOperationException($"Surrogates '{existing.Kind}' and '{transport.Kind}' cannot use the same {source} '{name}'.");
            }

            names.Add(name, transport);
        }
    }
}
