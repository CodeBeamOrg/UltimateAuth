using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.ResourceApi;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

internal sealed class ResourceCompositeSessionIdResolver : ISessionIdResolver
{
    private readonly ResourceApiAuthModeProvider _modeProvider;
    private readonly UAuthResourceApiOptions _options;
    private readonly ITransportCredentialResolver _credentialResolver;

    public ResourceCompositeSessionIdResolver(
        ResourceApiAuthModeProvider modeProvider,
        IOptions<UAuthResourceApiOptions> options,
        ITransportCredentialResolver credentialResolver)
    {
        _modeProvider = modeProvider;
        _options = options.Value;
        _credentialResolver = credentialResolver;
    }

    public async ValueTask<AuthSessionId?> ResolveAsync(HttpContext context, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var mode = _modeProvider.Mode;

        if (mode is not (UAuthMode.PureOpaque or UAuthMode.Hybrid))
        {
            return null;
        }

        var sessionDelivery = new EffectiveGrantDelivery(
            GrantKind.Session,
            TokenFormat.Opaque,
            _options.Auth.Session.DeliveryMode,
            name: "Authorization",
            headerFormat: HeaderTokenFormat.Bearer,
            cookie: new UAuthCookieOptions
            {
                Name = _options.Auth.Session.CookieName
            });

        var response = new EffectiveAuthResponse(
            sessionDelivery,
            EffectiveGrantDelivery.Disabled(GrantKind.AccessToken),
            EffectiveGrantDelivery.Disabled(GrantKind.RefreshToken),
            EffectiveRedirectResponse.Disabled);

        var credential = await _credentialResolver.ResolveAsync(context, mode, response);

        if (credential is null || credential.Kind != TransportCredentialKind.Session)
        {
            return null;
        }

        return AuthSessionId.TryCreate(
            credential.Value,
            out var sessionId)
                ? sessionId
                : null;
    }
}
