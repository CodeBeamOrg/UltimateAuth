using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Endpoints;
using CodeBeam.UltimateAuth.Server.Extensions;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Credentials.Reference;

public sealed class CredentialEndpointHandler : ICredentialEndpointHandler
{
    private readonly IAuthFlowContextAccessor _authFlow;
    private readonly IAccessContextFactory _accessContextFactory;
    private readonly ICredentialManagementService _credentials;

    public CredentialEndpointHandler(IAuthFlowContextAccessor authFlow, IAccessContextFactory accessContextFactory, ICredentialManagementService credentials)
    {
        _authFlow = authFlow;
        _accessContextFactory = accessContextFactory;
        _credentials = credentials;
    }

    public async Task<IResult> GetAllAsync(HttpContext ctx)
    {
        if (!TryGetSelf(out var flow, out var error))
            return error!;

        var accessContext = await _accessContextFactory.CreateAsync(
            flow,
            action: UAuthActions.Credentials.ListSelf,
            resource: "credentials",
            resourceId: flow.UserKey!.Value);

        var result = await _credentials.GetAllAsync(accessContext, ctx.RequestAborted);
        return Results.Ok(result);
    }

    public async Task<IResult> AddAsync(HttpContext ctx)
    {
        if (!TryGetSelf(out var flow, out var error))
            return error!;

        var request = await ctx.ReadJsonAsync<AddCredentialRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            flow,
            action: UAuthActions.Credentials.AddSelf,
            resource: "credentials",
            resourceId: flow.UserKey!.Value);

        var result = await _credentials.AddAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok(result);
    }

    public async Task<IResult> ChangeSecretAsync(HttpContext ctx)
    {
        if (!TryGetSelf(out var flow, out var error))
            return error!;

        var request = await ctx.ReadJsonAsync<ChangeCredentialRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            flow,
            action: UAuthActions.Credentials.ChangeSelf,
            resource: "credentials",
            resourceId: flow.UserKey!.Value);

        var result = await _credentials.ChangeSecretAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok(result);
    }


    public async Task<IResult> RevokeAsync(HttpContext ctx)
    {
        if (!TryGetSelf(out var flow, out var error))
            return error!;

        var request = await ctx.ReadJsonAsync<RevokeCredentialRequest>(
            ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            flow,
            action: UAuthActions.Credentials.RevokeSelf,
            resource: "credentials",
            resourceId: flow.UserKey!.Value);

        var result = await _credentials.RevokeAsync(
            accessContext,
            request,
            ctx.RequestAborted);

        if (!result.IsSuccess)
            return MapCredentialActionFailure(result);

        return Results.NoContent();
    }

    public async Task<IResult> BeginResetAsync(HttpContext ctx)
    {
        // Don't call TryGetSelf here, as the user might be locked out and thus not authenticated.
        var flow = _authFlow.Current;

        var request = await ctx.ReadJsonAsync<BeginResetCredentialRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            flow,
            action: UAuthActions.Credentials.BeginResetAnonymous,
            resource: "credentials",
            resourceId: request.Identifier);

        var result = await _credentials.BeginResetAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok(result);
    }

    public async Task<IResult> CompleteResetAsync(HttpContext ctx)
    {
        // Don't call TryGetSelf here, as the user might be locked out and thus not authenticated.
        var flow = _authFlow.Current;

        var request = await ctx.ReadJsonAsync<CompleteResetCredentialRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            flow,
            action: UAuthActions.Credentials.CompleteResetAnonymous,
            resource: "credentials",
            resourceId: request.Identifier);

        var result = await _credentials.CompleteResetAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok(result);
    }

    public async Task<IResult> GetAllAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var accessContext = await _accessContextFactory.CreateAsync(
            flow,
            action: UAuthActions.Credentials.ListAdmin,
            resource: "credentials",
            resourceId: userKey.Value);

        var result = await _credentials.GetAllAsync(accessContext, ctx.RequestAborted);
        return Results.Ok(result);
    }

    public async Task<IResult> AddAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<AddCredentialRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            flow,
            action: UAuthActions.Credentials.AddAdmin,
            resource: "credentials",
            resourceId: userKey.Value);

        var result = await _credentials.AddAsync(accessContext, request, ctx.RequestAborted);

        return Results.Ok(result);
    }

    public async Task<IResult> ChangeSecretAdminAsync(UserKey userKey, HttpContext ctx)
    {
        if (!TryGetSelf(out var flow, out var error))
            return error!;

        var request = await ctx.ReadJsonAsync<ChangeCredentialRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            flow,
            action: UAuthActions.Credentials.ChangeAdmin,
            resource: "credentials",
            resourceId: userKey.Value);

        var result = await _credentials.ChangeSecretAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok(result);
    }


    public async Task<IResult> RevokeAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;

        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<RevokeCredentialRequest>(
            ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            flow,
            action: UAuthActions.Credentials.RevokeAdmin,
            resource: "credentials",
            resourceId: userKey.Value);

        var result = await _credentials.RevokeAsync(
            accessContext,
            request,
            ctx.RequestAborted);

        if (!result.IsSuccess)
            return MapCredentialActionFailure(result);

        return Results.NoContent();
    }


    public async Task<IResult> DeleteAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;

        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<DeleteCredentialRequest>(
            ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            flow,
            action: UAuthActions.Credentials.DeleteAdmin,
            resource: "credentials",
            resourceId: userKey.Value);

        var result = await _credentials.DeleteAsync(
            accessContext,
            request,
            ctx.RequestAborted);

        if (!result.IsSuccess)
            return MapCredentialActionFailure(result);

        return Results.NoContent();
    }

    public async Task<IResult> RestoreAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;

        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<RestoreCredentialRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            flow,
            action: UAuthActions.Credentials.RestoreAdmin,
            resource: "credentials",
            resourceId: userKey.Value);

        var result = await _credentials.RestoreAsync(accessContext, request.Id, ctx.RequestAborted);

        if (!result.IsSuccess)
            return MapCredentialActionFailure(result);

        return Results.NoContent();
    }

    public async Task<IResult> PurgeAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;

        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<PurgeCredentialRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            flow,
            action: UAuthActions.Credentials.PurgeAdmin,
            resource: "credentials",
            resourceId: userKey.Value);

        var result = await _credentials.PurgeAsync(accessContext, request.Id, ctx.RequestAborted);

        if (!result.IsSuccess)
            return MapCredentialActionFailure(result);

        return Results.NoContent();
    }


    public async Task<IResult> BeginResetAdminAsync(UserKey userKey, HttpContext ctx)
    {
        if (!TryGetSelf(out var flow, out var error))
            return error!;

        var request = await ctx.ReadJsonAsync<BeginResetCredentialRequest>(
            ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            flow,
            action: UAuthActions.Credentials.BeginResetAdmin,
            resource: "credentials",
            resourceId: userKey.Value);

        var result = await _credentials.BeginResetAsync(accessContext, request, ctx.RequestAborted);

        return Results.Ok(result);
    }


    public async Task<IResult> CompleteResetAdminAsync(UserKey userKey, HttpContext ctx)
    {
        if (!TryGetSelf(out var flow, out var error))
            return error!;

        var request = await ctx.ReadJsonAsync<CompleteResetCredentialRequest>(
            ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            flow,
            action: UAuthActions.Credentials.CompleteResetAdmin,
            resource: "credentials",
            resourceId: userKey.Value);

        var result = await _credentials.CompleteResetAsync(accessContext, request, ctx.RequestAborted);

        return Results.Ok(result);
    }

    private bool TryGetSelf(out AuthFlowContext flow, out IResult? error)
    {
        flow = _authFlow.Current;
        if (!flow.IsAuthenticated || flow.UserKey is null)
        {
            error = Results.Unauthorized();
            return false;
        }

        error = null;
        return true;
    }


    private static IResult MapCredentialActionFailure(CredentialActionResult result)
    {
        var reason = result.Error ?? "credential_action_failed";

        return reason switch
        {
            "credential_not_found" => Results.Problem(
                statusCode: StatusCodes.Status404NotFound,
                title: "Credential not found",
                detail: reason),

            _ => Results.Problem(
                statusCode: StatusCodes.Status400BadRequest,
                title: "Credential action failed",
                detail: reason)
        };
    }
}
