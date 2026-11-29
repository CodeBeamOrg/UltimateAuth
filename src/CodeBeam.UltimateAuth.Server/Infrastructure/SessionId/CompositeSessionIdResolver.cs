using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Options;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

public sealed class CompositeSessionIdResolver : ISessionIdResolver
{
    private readonly IReadOnlyDictionary<string, IInnerSessionIdResolver> _resolvers;
    private readonly IApplicationProfileReader _applicationProfileReader;
    private readonly IEffectiveServerOptionsProvider _effectiveOptionsProvider;
    private readonly IAuthResponseResolver _authResponseResolver;
    private readonly ITransportCredentialResolver _transportCredentialResolver;

    internal CompositeSessionIdResolver(
        IEnumerable<IInnerSessionIdResolver> resolvers,
        IApplicationProfileReader applicationProfileReader,
        IEffectiveServerOptionsProvider effectiveOptionsProvider,
        IAuthResponseResolver authResponseResolver,
        ITransportCredentialResolver transportCredentialResolver)
    {
        _resolvers = resolvers.ToDictionary(r => r.Name, StringComparer.OrdinalIgnoreCase);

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

        if (effective.Mode == UAuthMode.Hybrid)
        {
            var response = _authResponseResolver.ResolveForAuthentication(effective.Mode, applicationProfile, effective);
            var credential = await _transportCredentialResolver.ResolveAsync(context, effective.Mode, response);

            if (credential is null)
                return null;

            return AuthSessionId.TryCreate(credential.Value, out var sessionId) ? sessionId : null;
        }

        var options = effective.Options.SessionResolution;

        foreach (var name in options.Order)
        {
            if (!IsEnabled(name, options))
                continue;

            if (!_resolvers.TryGetValue(name, out var resolver))
                continue;

            var id = resolver.Resolve(context);

            if (id is not null)
                return id;
        }

        return null;
    }

    private static bool IsEnabled(string name, UAuthSessionResolutionOptions options)
    {
        if (name.Equals("Bearer", StringComparison.OrdinalIgnoreCase))
            return options.EnableBearer;

        if (name.Equals("Header", StringComparison.OrdinalIgnoreCase))
            return options.EnableHeader;

        if (name.Equals("Cookie", StringComparison.OrdinalIgnoreCase))
            return options.EnableCookie;

        if (name.Equals("Query", StringComparison.OrdinalIgnoreCase))
            return options.EnableQuery;

        return false;
    }
}
