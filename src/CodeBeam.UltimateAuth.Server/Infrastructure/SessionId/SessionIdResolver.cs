using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

public sealed class SessionIdResolver : ISessionIdResolver
{
    private readonly IApplicationProfileReader _applicationProfileReader;
    private readonly IEffectiveServerOptionsProvider _effectiveOptionsProvider;
    private readonly IAuthResponseResolver _authResponseResolver;
    private readonly ISurrogateResolver _surrogateResolver;

    internal SessionIdResolver(
        IApplicationProfileReader applicationProfileReader,
        IEffectiveServerOptionsProvider effectiveOptionsProvider,
        IAuthResponseResolver authResponseResolver,
        ISurrogateResolver surrogateResolver)
    {
        _applicationProfileReader = applicationProfileReader;
        _effectiveOptionsProvider = effectiveOptionsProvider;
        _authResponseResolver = authResponseResolver;
        _surrogateResolver = surrogateResolver;
    }

    public async ValueTask<AuthSessionId?> ResolveAsync(HttpContext context, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var applicationProfile = await _applicationProfileReader.ReadAsync(context);

        var effective = _effectiveOptionsProvider.GetEffective(context, applicationProfile);

        if (!effective.Mode.UsesSessionIdForAuthentication())
            return null;

        var response = _authResponseResolver.ResolveForAuthentication(effective.Mode, applicationProfile, effective);

        var surrogate = await _surrogateResolver.ResolveAsync(context, response.SessionIdTransport);

        if (surrogate is null || surrogate.Kind != SurrogateKind.SessionId)
        {
            return null;
        }

        return AuthSessionId.TryCreate(
            surrogate.Value,
            out var sessionId)
                ? sessionId
                : null;
    }
}
