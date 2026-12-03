using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.ResourceApi;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

internal sealed class ResourceSessionIdResolver : ISessionIdResolver
{
    private readonly ResourceApiAuthModeProvider _modeProvider;
    private readonly UAuthResourceApiOptions _options;
    private readonly ISurrogateResolver _surrogateResolver;

    public ResourceSessionIdResolver(
        ResourceApiAuthModeProvider modeProvider,
        IOptions<UAuthResourceApiOptions> options,
        ISurrogateResolver surrogateResolver)
    {
        _modeProvider = modeProvider;
        _options = options.Value;
        _surrogateResolver = surrogateResolver;
    }

    public async ValueTask<AuthSessionId?> ResolveAsync(HttpContext context, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (!_modeProvider.Mode.UsesSessionIdForAuthentication())
            return null;

        var transport = ResourceSurrogateTransportFactory.CreateSessionId(_options.Auth);

        var surrogate = await _surrogateResolver.ResolveAsync(context, transport);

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
