using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Extensions;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

internal sealed class SurrogateResolver : ISurrogateResolver
{
    public async ValueTask<ResolvedSurrogate?> ResolveAsync(HttpContext context, EffectiveSurrogateTransport transport)
    {
        var value = SurrogateReader.Read(context, transport);

        if (value is null)
            return null;

        return new ResolvedSurrogate
        {
            Kind = transport.Kind,
            Value = value,
            TenantId = context.GetTenant().Value,
            Device = await context.GetDeviceAsync()
        };
    }
}
