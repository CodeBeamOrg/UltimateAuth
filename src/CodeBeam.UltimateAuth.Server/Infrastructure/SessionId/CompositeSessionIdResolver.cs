using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Options;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

public sealed class CompositeSessionIdResolver : ISessionIdResolver
{
    private readonly IApplicationProfileReader _applicationProfileReader;

    private readonly IEffectiveServerOptionsProvider _effectiveOptionsProvider;

    private readonly IAuthResponseResolver _authResponseResolver;

    private readonly ITransportCredentialResolver _transportCredentialResolver;

    internal CompositeSessionIdResolver(
        IApplicationProfileReader applicationProfileReader,
        IEffectiveServerOptionsProvider effectiveOptionsProvider,
        IAuthResponseResolver authResponseResolver,
        ITransportCredentialResolver transportCredentialResolver)
    {
        _applicationProfileReader = applicationProfileReader;
        _effectiveOptionsProvider = effectiveOptionsProvider;
        _authResponseResolver = authResponseResolver;
        _transportCredentialResolver = transportCredentialResolver;
    }

    public async ValueTask<AuthSessionId?> ResolveAsync(HttpContext context, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var applicationProfile = await _applicationProfileReader.ReadAsync(context);

        var effective = _effectiveOptionsProvider.GetEffective(context, applicationProfile);

        // JWT-based modes must never resolve an opaque session authentication credential.
        if (effective.Mode is not (UAuthMode.PureOpaque or UAuthMode.Hybrid))
        {
            return null;
        }

        var response = _authResponseResolver.ResolveForAuthentication(effective.Mode, applicationProfile, effective);

        var credential = await _transportCredentialResolver.ResolveAsync(context, effective.Mode, response);

        if (credential is null || credential.Kind != TransportCredentialKind.Session)
        {
            return null;
        }

        return AuthSessionId.TryCreate(credential.Value, out var sessionId)
            ? sessionId
            : null;
    }
}
