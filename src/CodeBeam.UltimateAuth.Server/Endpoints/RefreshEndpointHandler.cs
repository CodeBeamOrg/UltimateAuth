using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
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
    private readonly IUAuthJwtValidator _jwtValidator;

    public RefreshEndpointHandler(
        IAuthFlowContextAccessor authContext,
        IRefreshFlowService refreshFlow,
        ISurrogateResponseWriter credentialWriter,
        IRefreshResponseWriter refreshWriter,
        IRefreshTokenResolver refreshTokenResolver,
        IRefreshResponsePolicy refreshPolicy,
        IUAuthJwtValidator jwtValidator)
    {
        _authContext = authContext;
        _refreshFlow = refreshFlow;
        _credentialWriter = credentialWriter;
        _refreshWriter = refreshWriter;
        _refreshTokenResolver = refreshTokenResolver;
        _refreshPolicy = refreshPolicy;
        _jwtValidator = jwtValidator;
    }

    public async Task<IResult> RefreshAsync(HttpContext ctx)
    {
        var flow = _authContext.Current;

        if (flow == null)
        {
            return Results.BadRequest("No AuthFlowContext is found.");
        }

        RefreshIdentityBinding? expectedIdentity = null;

        if (flow.EffectiveMode is (UAuthMode.PureJwt or UAuthMode.SemiHybrid) &&
            flow.Response.RefreshTokenTransport.Mode == SurrogateTransport.Cookie &&
            ctx.Request.Headers.TryGetValue("Authorization", out var authorization))
        {
            if (authorization.Count != 1 || !TryReadBearerToken(authorization[0], out var accessToken))
            {
                return Results.Unauthorized();
            }

            expectedIdentity = await ResolveExpectedIdentityAsync(flow, accessToken, ctx.RequestAborted);

            if (expectedIdentity is null)
            {
                return Results.Unauthorized();
            }
        }

        var request = new RefreshFlowRequest
        {
            SessionId = flow.Session?.SessionId,
            RefreshToken = _refreshTokenResolver.Resolve(ctx),
            Device = flow.Device,
            ExpectedIdentity = expectedIdentity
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

    private static bool TryReadBearerToken(string? authorization, out string token)
    {
        token = string.Empty;

        if (!System.Net.Http.Headers.AuthenticationHeaderValue.TryParse(authorization, out var header))
            return false;

        if (!string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase))
            return false;

        if (string.IsNullOrWhiteSpace(header.Parameter))
            return false;

        token = header.Parameter;

        return true;
    }

    private async Task<RefreshIdentityBinding?> ResolveExpectedIdentityAsync(AuthFlowContext flow, string accessToken, CancellationToken ct)
    {
        var identity = await _jwtValidator.ValidateForRefreshContinuityAsync(accessToken, flow.Tenant, ct);

        if (identity is null)
            return null;

        if (!string.Equals(identity.TenantId, flow.Tenant.Value, StringComparison.Ordinal))
            return null;

        if (!UserKey.TryParse(identity.Subject, null, out var userKey))
            return null;

        var deviceClaims = identity.Claims
            .Where(x => x.Type == "device_id")
            .ToArray();

        if (deviceClaims.Length != 1 || !DeviceId.TryCreate(deviceClaims[0].Value, out var deviceId))
            return null;

        if (flow.Device.DeviceId != deviceId)
            return null;

        var sessionClaims = identity.Claims
            .Where(x => x.Type == "sid")
            .ToArray();

        AuthSessionId? sessionId = null;

        if (flow.EffectiveMode == UAuthMode.SemiHybrid)
        {
            if (sessionClaims.Length != 1 || !AuthSessionId.TryCreate(sessionClaims[0].Value, out var parsedSessionId))
            {
                return null;
            }

            sessionId = parsedSessionId;
        }
        else if (sessionClaims.Length != 0)
        {
            // PureJwt must not contain a session binding.
            return null;
        }

        return new RefreshIdentityBinding
        {
            Tenant = flow.Tenant,
            UserKey = userKey,
            DeviceId = deviceId,
            SessionId = sessionId
        };
    }
}
