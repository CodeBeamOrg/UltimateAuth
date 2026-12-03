using CodeBeam.UltimateAuth.Server.Domain;

namespace CodeBeam.UltimateAuth.Server.Auth;

// TODO: Support collision detection with externally configured authentication schemes and reserved credential transport names.
internal static class SurrogateTransportCollisionValidator
{
    public static void Validate(EffectiveAuthResponse response)
    {
        var grants = new[]
        {
            response.SessionIdTransport,
            response.AccessTokenTransport,
            response.RefreshTokenTransport
        };

        ValidateNames(grants, SurrogateTransport.Cookie, grant => grant.Cookie?.Name, "cookie");

        ValidateNames(grants, SurrogateTransport.Header, grant => grant.Name, "response header");

        ValidateNames(grants, SurrogateTransport.Header, grant => grant.RequestHeaderName, "request header");
    }

    private static void ValidateNames(
        IEnumerable<EffectiveSurrogateTransport> grants,
        SurrogateTransport mode,
        Func<EffectiveSurrogateTransport, string?> nameSelector,
        string source)
    {
        var names = new Dictionary<string, EffectiveSurrogateTransport>(StringComparer.OrdinalIgnoreCase);

        foreach (var grant in grants)
        {
            if (grant.Mode != mode)
                continue;

            var name = nameSelector(grant);

            if (string.IsNullOrWhiteSpace(name))
            {
                throw new InvalidOperationException($"Grant '{grant.Kind}' requires a valid {source} name.");
            }

            if (names.TryGetValue(name, out var existing))
            {
                throw new InvalidOperationException(
                    $"Grants '{existing.Kind}' and '{grant.Kind}' " +
                    $"cannot use the same {source} '{name}'.");
            }

            names.Add(name, grant);
        }
    }
}
