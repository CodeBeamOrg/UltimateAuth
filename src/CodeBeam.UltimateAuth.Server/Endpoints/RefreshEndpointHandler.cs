using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Flows;
using CodeBeam.UltimateAuth.Server.Services;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Endpoints;

public sealed class RefreshEndpointHandler : IRefreshEndpointHandler
{
    private readonly IAuthFlowContextAccessor _authContext;
    private readonly IRefreshFlowService _refreshFlow;
    private readonly ISurrogateResponseWriter _credentialWriter;
    private readonly IRefreshResponseWriter _refreshWriter;
    private readonly IRefreshTokenResolver _refreshTokenResolver;
    private readonly IRefreshResponsePolicy _refreshPolicy;

    public RefreshEndpointHandler(
        IAuthFlowContextAccessor authContext,
        IRefreshFlowService refreshFlow,
        ISurrogateResponseWriter credentialWriter,
        IRefreshResponseWriter refreshWriter,
        IRefreshTokenResolver refreshTokenResolver,
        IRefreshResponsePolicy refreshPolicy)
    {
        _authContext = authContext;
        _refreshFlow = refreshFlow;
        _credentialWriter = credentialWriter;
        _refreshWriter = refreshWriter;
        _refreshTokenResolver = refreshTokenResolver;
        _refreshPolicy = refreshPolicy;
    }

    public async Task<IResult> RefreshAsync(HttpContext ctx)
    {
        var flow = _authContext.Current;

        if (flow == null)
        {
            return Results.BadRequest("No AuthFlowContext is found.");
        }

        var request = new RefreshFlowRequest
        {
            SessionId = flow.Session?.SessionId,
            RefreshToken = _refreshTokenResolver.Resolve(ctx),
            Device = flow.Device,
        };

        var result = await _refreshFlow.RefreshAsync(flow, request, ctx.RequestAborted);

        if (!result.IsSuccess)
        {
            return Results.Unauthorized();
        }

        var primary = _refreshPolicy.SelectPrimary(flow, request, result);

        if (primary == SurrogateKind.SessionId && result.SessionId is not null)
        {
            _credentialWriter.Write(ctx, SurrogateKind.SessionId, result.SessionId.Value);
        }
        else if (primary == SurrogateKind.AccessToken && result.AccessToken is not null)
        {
            _credentialWriter.Write(ctx, SurrogateKind.AccessToken, result.AccessToken);
        }

        if (_refreshPolicy.WriteRefreshToken(flow) && result.RefreshToken is not null)
        {
            _credentialWriter.Write(ctx, SurrogateKind.RefreshToken, result.RefreshToken);
        }

        if (flow.Options.Diagnostics.EnableRefreshDetails)
        {
            _refreshWriter.Write(ctx, result.Outcome);
        }
        return Results.NoContent();
    }
}
