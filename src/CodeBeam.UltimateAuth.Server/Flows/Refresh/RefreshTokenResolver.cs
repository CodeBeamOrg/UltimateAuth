using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Flows;

internal sealed class RefreshTokenResolver : IRefreshTokenResolver
{
    private readonly IAuthFlowContextAccessor _authContext;

    public RefreshTokenResolver(IAuthFlowContextAccessor authContext)
    {
        _authContext = authContext;
    }

    public string? Resolve(HttpContext context)
    {
        var flow = _authContext.Current;

        if (flow is null)
            return null;

        return GrantCredentialReader.Read(context, flow.Response.RefreshTokenDelivery);
    }
}
