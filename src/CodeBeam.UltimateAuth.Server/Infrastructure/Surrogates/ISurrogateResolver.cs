using CodeBeam.UltimateAuth.Server.Auth;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

public interface ISurrogateResolver
{
    ValueTask<ResolvedSurrogate?> ResolveAsync(HttpContext context, EffectiveSurrogateTransport transport);
}
