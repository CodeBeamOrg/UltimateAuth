using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Extensions;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

internal sealed class TransportCredentialResolver : ITransportCredentialResolver
{
    private readonly IPrimaryTokenResolver _primaryTokenResolver;

    public TransportCredentialResolver(IPrimaryTokenResolver primaryTokenResolver)
    {
        _primaryTokenResolver = primaryTokenResolver;
    }

    public async ValueTask<TransportCredential?> ResolveAsync(HttpContext context, UAuthMode mode, EffectiveAuthResponse response)
    {
        var primaryToken = _primaryTokenResolver.Resolve(mode);

        var (delivery, kind) = primaryToken switch
        {
            PrimaryTokenKind.Session =>
                (
                    response.SessionIdDelivery,
                    TransportCredentialKind.Session
                ),

            PrimaryTokenKind.AccessToken =>
                (
                    response.AccessTokenDelivery,
                    TransportCredentialKind.AccessToken
                ),

            _ => throw new InvalidOperationException($"Unsupported primary token kind: {primaryToken}")
        };

        var value = GrantCredentialReader.Read(context, delivery);

        if (value is null)
            return null;

        return new TransportCredential
        {
            Kind = kind,
            Value = value,
            TenantId = context.GetTenant().Value,
            Device = await context.GetDeviceAsync()
        };
    }
}
