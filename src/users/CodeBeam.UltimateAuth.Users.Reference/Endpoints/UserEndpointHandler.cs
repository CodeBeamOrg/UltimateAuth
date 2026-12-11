using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Endpoints;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Users.Contracts;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Users.Reference;

public sealed class UserEndpointHandler : IUserEndpointHandler
{
    private readonly IAuthFlowContextAccessor _authFlow;
    private readonly IAccessContextFactory _accessContextFactory;
    private readonly IUserApplicationService _users;

    public UserEndpointHandler(IAuthFlowContextAccessor authFlow, IAccessContextFactory accessContextFactory, IUserApplicationService users)
    {
        _authFlow = authFlow;
        _accessContextFactory = accessContextFactory;
        _users = users;
    }

    public async Task<IResult> QueryUsersAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;

        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var query = await ctx.ReadJsonAsync<UserQuery>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.Users.QueryAdmin,
            resource: "users");

        var result = await _users.QueryUsersAsync(accessContext, query, ctx.RequestAborted);

        return Results.Ok(result);
    }

    public async Task<IResult> GetUsersByKeysAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;

        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<GetUsersByKeysRequest>(ctx.RequestAborted);

        if (request?.UserKeys is null)
            return Results.BadRequest();

        const int maxBatchSize = 250;

        var keys = request.UserKeys.Distinct().ToArray();

        if (keys.Length > maxBatchSize)
        {
            return Results.BadRequest(new
            {
                Error = "user_batch_size_exceeded"
            });
        }

        var accessContext =
            await _accessContextFactory.CreateForUserTargetsAsync(
                authFlow: flow,
                action: UAuthActions.Users.GetByKeysAdmin,
                resource: "users",
                targetUserKeys: keys,
                ct: ctx.RequestAborted);

        var result = await _users.GetUsersByKeysAsync(accessContext, keys, ctx.RequestAborted);

        return Results.Ok(result);
    }

    public async Task<IResult> CreateAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;

        var request = await ctx.ReadJsonAsync<CreateUserRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.Users.CreateAnonymous,
            resource: "users");

        var result = await _users.CreateUserAsync(accessContext, request, ctx.RequestAborted);

        return result.IsSuccess
            ? Results.Ok(result)
            : Results.BadRequest(result);
    }

    public async Task<IResult> CreateAdminAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<CreateUserRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.Users.CreateAdmin,
            resource: "users");

        var result = await _users.CreateUserAsync(accessContext, request, ctx.RequestAborted);

        return result.IsSuccess
            ? Results.Ok(result)
            : Results.BadRequest(result);
    }

    public async Task<IResult> ChangeStatusSelfAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<ChangeUserStatusSelfRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.Users.ChangeStatusSelf,
            resource: "users",
            resourceId: flow?.UserKey?.Value);

        var result = await _users.ChangeUserStatusAsync(accessContext, request, ctx.RequestAborted);

        return result.IsSuccess
            ? Results.Ok(result)
            : Results.Problem(
                statusCode: StatusCodes.Status400BadRequest,
                detail: result.FailureReason);
    }

    public async Task<IResult> ChangeStatusAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<ChangeUserStatusAdminRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.Users.ChangeStatusAdmin,
            resource: "users",
            resourceId: userKey.Value);

        var result = await _users.ChangeUserStatusAsync(accessContext, request, ctx.RequestAborted);

        return result.IsSuccess
            ? Results.Ok(result)
            : Results.Problem(
                statusCode: StatusCodes.Status400BadRequest,
                detail: result.FailureReason);
    }

    public async Task<IResult> GetMeAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<GetProfileRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserProfiles.GetSelf,
            resource: "users",
            resourceId: flow?.UserKey?.Value);

        var profile = await _users.GetMeAsync(accessContext, request?.ProfileKey, ctx.RequestAborted);
        return Results.Ok(profile);
    }

    public async Task<IResult> GetUserAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<GetProfileRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserProfiles.GetAdmin,
            resource: "users",
            resourceId: userKey.Value);

        var profile = await _users.GetUserProfileAsync(accessContext, request?.ProfileKey, ctx.RequestAborted);
        return Results.Ok(profile);
    }

    public async Task<IResult> UpdateMeAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<UpdateProfileRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserProfiles.UpdateSelf,
            resource: "users",
            resourceId: flow?.UserKey?.Value);

        await _users.UpdateUserProfileAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> UpdateUserAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<UpdateProfileRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserProfiles.UpdateAdmin,
            resource: "users",
            resourceId: userKey.Value);

        await _users.UpdateUserProfileAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> DeleteMeAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.Users.DeleteSelf,
            resource: "users",
            resourceId: flow?.UserKey?.Value);

        await _users.DeleteMeAsync(accessContext, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> DeleteAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.Users.DeleteAdmin,
            resource: "users",
            resourceId: userKey.Value);

        var result = await _users.DeleteUserAsync(accessContext, ctx.RequestAborted);

        return Results.Ok(result);
    }

    public async Task<IResult> RestoreAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;

        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.Users.RestoreAdmin,
            resource: "users",
            resourceId: userKey.Value);

        await _users.RestoreUserAsync(accessContext, ctx.RequestAborted);

        return Results.Ok();
    }

    public async Task<IResult> PurgeAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;

        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.Users.PurgeAdmin,
            resource: "users",
            resourceId: userKey.Value);

        await _users.PurgeUserAsync(accessContext, ctx.RequestAborted);

        return Results.Ok();
    }

    public async Task<IResult> GetMyProfilesAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;

        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var query = await ctx.ReadJsonAsync<UserProfileQuery>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserProfiles.ListSelf,
            resource: "users",
            resourceId: flow.UserKey!.Value);

        var result = await _users.GetProfilesByUserAsync(accessContext, query, ctx.RequestAborted);
        return Results.Ok(result);
    }

    public async Task<IResult> GetUserProfilesAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;

        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var query = await ctx.ReadJsonAsync<UserProfileQuery>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserProfiles.ListAdmin,
            resource: "users",
            resourceId: userKey.Value);

        var result = await _users.GetProfilesByUserAsync(accessContext, query, ctx.RequestAborted);
        return Results.Ok(result);
    }

    public async Task<IResult> CreateProfileSelfAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<CreateProfileRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserProfiles.CreateSelf,
            resource: "users",
            resourceId: flow.UserKey!.Value);

        await _users.CreateProfileAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> CreateProfileAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<CreateProfileRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserProfiles.CreateAdmin,
            resource: "users",
            resourceId: userKey.Value);

        await _users.CreateProfileAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> DeleteProfileSelfAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<DeleteProfileRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserProfiles.DeleteSelf,
            resource: "users",
            resourceId: flow.UserKey!.Value);

        await _users.DeleteProfileAsync(accessContext, request.ProfileKey, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> DeleteProfileAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<DeleteProfileRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserProfiles.DeleteAdmin,
            resource: "users",
            resourceId: userKey.Value);

        await _users.DeleteProfileAsync(accessContext, request.ProfileKey, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> RestoreProfileSelfAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;

        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<RestoreProfileRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserProfiles.RestoreSelf,
            resource: "users",
            resourceId: flow.UserKey!.Value);

        await _users.RestoreProfileAsync(accessContext, request.ProfileKey, ctx.RequestAborted);

        return Results.Ok();
    }

    public async Task<IResult> RestoreProfileAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;

        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<RestoreProfileRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserProfiles.RestoreAdmin,
            resource: "users",
            resourceId: userKey.Value);

        await _users.RestoreProfileAsync(accessContext, request.ProfileKey, ctx.RequestAborted);

        return Results.Ok();
    }

    public async Task<IResult> PurgeProfileAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;

        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<PurgeProfileRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserProfiles.PurgeAdmin,
            resource: "users",
            resourceId: userKey.Value);

        await _users.PurgeProfileAsync(accessContext, request.ProfileKey, ctx.RequestAborted);

        return Results.Ok();
    }

    public async Task<IResult> GetMyIdentifiersAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<UserIdentifierQuery>(ctx.RequestAborted) ?? new UserIdentifierQuery();

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.GetSelf,
            resource: "users",
            resourceId: flow.UserKey!.Value);

        var result = await _users.GetIdentifiersByUserAsync(accessContext, request, ctx.RequestAborted);

        return Results.Ok(result);
    }

    public async Task<IResult> GetUserIdentifiersAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<UserIdentifierQuery>(ctx.RequestAborted) ?? new UserIdentifierQuery();

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.GetAdmin,
            resource: "users",
            resourceId: userKey.Value);

        var result = await _users.GetIdentifiersByUserAsync(accessContext, request, ctx.RequestAborted);

        return Results.Ok(result);
    }

    public async Task<IResult> IdentifierExistsSelfAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<IdentifierExistsRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.GetSelf,
            resource: "users",
            resourceId: flow.UserKey!.Value);

        var exists = await _users.UserIdentifierExistsAsync(
            accessContext,
            request.Type,
            request.Value,
            IdentifierExistenceScope.WithinUser,
            ctx.RequestAborted);

        return Results.Ok(new UserIdentifierExistsResponse
        {
            Exists = exists
        });
    }

    public async Task<IResult> IdentifierExistsAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<IdentifierExistsRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.GetAdmin,
            resource: "users",
            resourceId: userKey.Value);

        var exists = await _users.UserIdentifierExistsAsync(
            accessContext,
            request.Type,
            request.Value,
            IdentifierExistenceScope.TenantAny,
            ctx.RequestAborted);

        return Results.Ok(new UserIdentifierExistsResponse
        {
            Exists = exists
        });
    }

    public async Task<IResult> AddUserIdentifierSelfAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<AddUserIdentifierRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.AddSelf,
            resource: "users",
            resourceId: flow.UserKey!.Value);

        await _users.AddUserIdentifierAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> AddUserIdentifierAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<AddUserIdentifierRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.AddAdmin,
            resource: "users",
            resourceId: userKey.Value);

        await _users.AddUserIdentifierAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> UpdateUserIdentifierSelfAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<UpdateUserIdentifierRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.UpdateSelf,
            resource: "users",
            resourceId: flow.UserKey!.Value);

        await _users.UpdateUserIdentifierAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> UpdateUserIdentifierAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<UpdateUserIdentifierRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.UpdateAdmin,
            resource: "users",
            resourceId: userKey.Value);

        await _users.UpdateUserIdentifierAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> SetPrimaryUserIdentifierSelfAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<SetPrimaryUserIdentifierRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.SetPrimarySelf,
            resource: "users",
            resourceId: flow.UserKey!.Value);

        await _users.SetPrimaryUserIdentifierAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> SetPrimaryUserIdentifierAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<SetPrimaryUserIdentifierRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.SetPrimaryAdmin,
            resource: "users",
            resourceId: userKey.Value);

        await _users.SetPrimaryUserIdentifierAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> UnsetPrimaryUserIdentifierSelfAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<UnsetPrimaryUserIdentifierRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.UnsetPrimarySelf,
            resource: "users",
            resourceId: flow.UserKey!.Value);

        await _users.UnsetPrimaryUserIdentifierAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> UnsetPrimaryUserIdentifierAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<UnsetPrimaryUserIdentifierRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.UnsetPrimaryAdmin,
            resource: "users",
            resourceId: userKey.Value);

        await _users.UnsetPrimaryUserIdentifierAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> VerifyUserIdentifierSelfAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<VerifyUserIdentifierRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.VerifySelf,
            resource: "users",
            resourceId: flow.UserKey!.Value);

        await _users.VerifyUserIdentifierAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> VerifyUserIdentifierAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<VerifyUserIdentifierRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.VerifyAdmin,
            resource: "users",
            resourceId: userKey.Value);

        await _users.VerifyUserIdentifierAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> DeleteUserIdentifierSelfAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<DeleteUserIdentifierRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.DeleteSelf,
            resource: "users",
            resourceId: flow.UserKey!.Value);

        await _users.DeleteUserIdentifierAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> RestoreUserIdentifierSelfAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;

        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<RestoreUserIdentifierRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.RestoreSelf,
            resource: "users",
            resourceId: flow.UserKey!.Value);

        await _users.RestoreUserIdentifierAsync(accessContext, request.Id, ctx.RequestAborted);

        return Results.Ok();
    }

    public async Task<IResult> DeleteUserIdentifierAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;
        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<DeleteUserIdentifierRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.DeleteAdmin,
            resource: "users",
            resourceId: userKey.Value);

        await _users.DeleteUserIdentifierAsync(accessContext, request, ctx.RequestAborted);
        return Results.Ok();
    }

    public async Task<IResult> RestoreUserIdentifierAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;

        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<RestoreUserIdentifierRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.RestoreAdmin,
            resource: "users",
            resourceId: userKey.Value);

        await _users.RestoreUserIdentifierAsync(accessContext, request.Id, ctx.RequestAborted);

        return Results.Ok();
    }

    public async Task<IResult> PurgeUserIdentifierAdminAsync(UserKey userKey, HttpContext ctx)
    {
        var flow = _authFlow.Current;

        if (!flow.IsAuthenticated)
            return Results.Unauthorized();

        var request = await ctx.ReadJsonAsync<PurgeUserIdentifierRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.PurgeAdmin,
            resource: "users",
            resourceId: userKey.Value);

        await _users.PurgeUserIdentifierAsync(accessContext, request.Id, ctx.RequestAborted);

        return Results.Ok();
    }

    public async Task<IResult> CheckIdentifierAvailabilityAsync(HttpContext ctx)
    {
        var flow = _authFlow.Current;

        var request = await ctx.ReadJsonAsync<CheckUserIdentifierAvailabilityRequest>(ctx.RequestAborted);

        var accessContext = await _accessContextFactory.CreateAsync(
            authFlow: flow,
            action: UAuthActions.UserIdentifiers.CheckAvailability,
            resource: "users");

        var result = await _users.CheckIdentifierAvailabilityAsync(accessContext, request, ctx.RequestAborted);

        return Results.Ok(result);
    }
}
