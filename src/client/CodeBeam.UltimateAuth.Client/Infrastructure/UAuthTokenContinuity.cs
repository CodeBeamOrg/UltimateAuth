using CodeBeam.UltimateAuth.Core.Contracts;

namespace CodeBeam.UltimateAuth.Client.Infrastructure;

internal static class UAuthTokenContinuity
{
    public static bool IsContinuous(AccessToken previous, AccessToken replacement)
    {
        if (previous.Format != replacement.Format)
        {
            return false;
        }

        // An unchanged token cannot introduce a different identity.
        // Token metadata consistency is checked by the refresh executor.
        if (string.Equals(previous.Token, replacement.Token, StringComparison.Ordinal))
        {
            return true;
        }

        // Opaque tokens do not expose identity claims.
        // Their continuity must be guaranteed by the server.
        if (previous.Format != TokenFormat.Jwt)
        {
            return true;
        }

        if (!UAuthJwtIdentity.TryRead(previous, out var previousIdentity) ||
            !UAuthJwtIdentity.TryRead(replacement, out var replacementIdentity))
        {
            return false;
        }

        return previousIdentity == replacementIdentity;
    }
}
