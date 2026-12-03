using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Extensions;

public static class SurrogateResolverExtensions
{
    public static ValueTask<ResolvedSurrogate?> ResolvePrimaryAsync(this ISurrogateResolver resolver, HttpContext context, UAuthMode mode, EffectiveAuthResponse response)
    {
        var kind = mode.GetPrimarySurrogateKind();

        return resolver.ResolveAsync(context, response.GetTransport(kind));
    }
}
