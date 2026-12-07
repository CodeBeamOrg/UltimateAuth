using CodeBeam.UltimateAuth.Authorization.Contracts;
using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Events;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Client.Services;

internal sealed class UAuthAuthorizationClient : IAuthorizationClient
{
    private readonly IUAuthRequestClient _request;
    private readonly IUAuthClientEvents _events;
    private readonly UAuthClientOptions _options;

    public UAuthAuthorizationClient(IUAuthRequestClient request, IUAuthClientEvents events, IOptions<UAuthClientOptions> options)
    {
        _request = request;
        _events = events;
        _options = options.Value;
    }

    private string Url(string path) => UAuthUrlBuilder.Build(_options.Endpoints.BasePath, path, _options.MultiTenant);

    public async Task<UAuthResult<AuthorizationResult>> CheckAsync(AuthorizationCheckRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/me/authorization/check"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<AuthorizationResult>(raw);
    }

    public async Task<UAuthResult<UserRolesGetResult>> GetMyRolesAsync(PageRequest? request = null)
    {
        request ??= new PageRequest();
        var raw = await _request.SendJsonAsync(Url("/me/authorization/roles/get"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<UserRolesGetResult>(raw);
    }

    public async Task<UAuthResult<UserPermissionsResult>> GetMyPermissionsAsync()
    {
        var raw = await _request.SendJsonAsync(Url("/me/authorization/permissions/get"), new { }, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<UserPermissionsResult>(raw);
    }

    public async Task<UAuthResult<UserRolesGetResult>> GetUserRolesAsync(UserKey userKey, PageRequest? request = null)
    {
        request ??= new PageRequest();
        var raw = await _request.SendJsonAsync(Url($"/admin/authorization/users/{userKey.Value}/roles/get"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<UserRolesGetResult>(raw);
    }

    public async Task<UAuthResult> AssignRoleToUserAsync(AssignRoleRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/authorization/users/{request.UserKey.Value}/roles/assign"), request, UAuthRequestAuthentication.Recoverable);

        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(new UAuthStateEventArgsEmpty(UAuthStateEvent.AuthorizationChanged, _options.StateEvents.HandlingMode));
        }

        return result;
    }

    public async Task<UAuthResult> RemoveRoleFromUserAsync(RemoveRoleRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/authorization/users/{request.UserKey.Value}/roles/remove"), request, UAuthRequestAuthentication.Recoverable);

        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(new UAuthStateEventArgsEmpty(UAuthStateEvent.AuthorizationChanged, _options.StateEvents.HandlingMode));
        }

        return result;
    }

    public async Task<UAuthResult<RoleInfo>> CreateRoleAsync(CreateRoleRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/admin/authorization/roles/create"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<RoleInfo>(raw);
    }

    public async Task<UAuthResult<PagedResult<RoleInfo>>> QueryRolesAsync(RoleQuery request)
    {
        var raw = await _request.SendJsonAsync(Url("/admin/authorization/roles/query"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<PagedResult<RoleInfo>>(raw);
    }

    public async Task<UAuthResult> RenameRoleAsync(RenameRoleRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/authorization/roles/{request.Id.Value}/rename"), request, UAuthRequestAuthentication.Recoverable);
        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(new UAuthStateEventArgsEmpty(UAuthStateEvent.AuthorizationChanged, _options.StateEvents.HandlingMode));
        }

        return result;
    }

    public async Task<UAuthResult> SetRolePermissionsAsync(SetRolePermissionsRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/authorization/roles/{request.RoleId.Value}/permissions"), request, UAuthRequestAuthentication.Recoverable);
        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(new UAuthStateEventArgsEmpty(UAuthStateEvent.AuthorizationChanged, _options.StateEvents.HandlingMode));
        }

        return result;
    }

    public async Task<UAuthResult<RoleDeleteResult>> DeleteRoleAsync(DeleteRoleRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/authorization/roles/{request.Id.Value}/delete"), request, UAuthRequestAuthentication.Recoverable);
        var result = UAuthResultMapper.FromJson<RoleDeleteResult>(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(new UAuthStateEventArgsEmpty(UAuthStateEvent.AuthorizationChanged, _options.StateEvents.HandlingMode));
        }

        return result;
    }

    public async Task<UAuthResult> RestoreRoleAsync(RoleId roleId)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/authorization/roles/{roleId.Value}/restore"), null, UAuthRequestAuthentication.Recoverable);
        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(new UAuthStateEventArgsEmpty(UAuthStateEvent.AuthorizationChanged, _options.StateEvents.HandlingMode));
        }

        return result;
    }

    public async Task<UAuthResult> PurgeRoleAsync(RoleId roleId)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/authorization/roles/{roleId.Value}/purge"), null, UAuthRequestAuthentication.Recoverable);
        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(new UAuthStateEventArgsEmpty(UAuthStateEvent.AuthorizationChanged, _options.StateEvents.HandlingMode));
        }

        return result;
    }
}
