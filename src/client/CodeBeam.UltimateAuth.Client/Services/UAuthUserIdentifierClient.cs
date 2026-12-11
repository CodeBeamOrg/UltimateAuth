using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Events;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Users.Contracts;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Client.Services;

internal class UAuthUserIdentifierClient : IUserIdentifierClient
{
    private readonly IUAuthRequestClient _request;
    private readonly IUAuthClientEvents _events;
    private readonly UAuthClientOptions _options;

    public UAuthUserIdentifierClient(IUAuthRequestClient request, IUAuthClientEvents events, IOptions<UAuthClientOptions> options)
    {
        _request = request;
        _events = events;
        _options = options.Value;
    }

    private string Url(string path) => UAuthUrlBuilder.Build(_options.Endpoints.BasePath, path, _options.MultiTenant);

    public async Task<UAuthResult<PagedResult<UserIdentifierInfo>>> GetMyAsync(UserIdentifierQuery? request = null)
    {
        request ??= new UserIdentifierQuery();
        var raw = await _request.SendJsonAsync(Url("/me/identifiers/get"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<PagedResult<UserIdentifierInfo>>(raw);
    }

    public async Task<UAuthResult> AddMyAsync(AddUserIdentifierRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/me/identifiers/add"), request, UAuthRequestAuthentication.Recoverable);
        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(
                new UAuthStateEventArgs<AddUserIdentifierRequest>(UAuthStateEvent.IdentifiersChanged, _options.StateEvents.HandlingMode, request));
        }

        return result;
    }

    public async Task<UAuthResult> UpdateMyAsync(UpdateUserIdentifierRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/me/identifiers/update"), request, UAuthRequestAuthentication.Recoverable);
        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(new UAuthStateEventArgs<UpdateUserIdentifierRequest>(UAuthStateEvent.IdentifiersChanged, _options.StateEvents.HandlingMode, request));
        }
        return result;
    }

    public async Task<UAuthResult> SetMyPrimaryAsync(SetPrimaryUserIdentifierRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/me/identifiers/set-primary"), request, UAuthRequestAuthentication.Recoverable);
        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(new UAuthStateEventArgsEmpty(UAuthStateEvent.IdentifiersChanged, _options.StateEvents.HandlingMode));
        }
        return result;
    }

    public async Task<UAuthResult> UnsetMyPrimaryAsync(UnsetPrimaryUserIdentifierRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/me/identifiers/unset-primary"), request, UAuthRequestAuthentication.Recoverable);
        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(new UAuthStateEventArgsEmpty(UAuthStateEvent.IdentifiersChanged, _options.StateEvents.HandlingMode));
        }
        return result;
    }

    public async Task<UAuthResult> VerifyMyAsync(VerifyUserIdentifierRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/me/identifiers/verify"), request, UAuthRequestAuthentication.Recoverable);
        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(new UAuthStateEventArgsEmpty(UAuthStateEvent.IdentifiersChanged, _options.StateEvents.HandlingMode));
        }
        return result;
    }

    public async Task<UAuthResult> DeleteMyAsync(DeleteUserIdentifierRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/me/identifiers/delete"), request, UAuthRequestAuthentication.Recoverable);
        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(new UAuthStateEventArgsEmpty(UAuthStateEvent.IdentifiersChanged, _options.StateEvents.HandlingMode));
        }
        return result;
    }

    public async Task<UAuthResult<PagedResult<UserIdentifierInfo>>> GetUserAsync(UserKey userKey, UserIdentifierQuery? request = null)
    {
        request ??= new UserIdentifierQuery();
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/identifiers/get"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<PagedResult<UserIdentifierInfo>>(raw);
    }

    public async Task<UAuthResult> AddUserAsync(UserKey userKey, AddUserIdentifierRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/identifiers/add"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.From(raw);
    }

    public async Task<UAuthResult> UpdateUserAsync(UserKey userKey, UpdateUserIdentifierRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/identifiers/update"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.From(raw);
    }

    public async Task<UAuthResult> SetUserPrimaryAsync(UserKey userKey, SetPrimaryUserIdentifierRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/identifiers/set-primary"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.From(raw);
    }

    public async Task<UAuthResult> UnsetUserPrimaryAsync(UserKey userKey, UnsetPrimaryUserIdentifierRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/identifiers/unset-primary"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.From(raw);
    }

    public async Task<UAuthResult> VerifyUserAsync(UserKey userKey, VerifyUserIdentifierRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/identifiers/verify"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.From(raw);
    }

    public async Task<UAuthResult> DeleteUserAsync(UserKey userKey, DeleteUserIdentifierRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/identifiers/delete"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.From(raw);
    }

    public async Task<UAuthResult<UserIdentifierAvailabilityResult>> CheckAvailabilityAsync(CheckUserIdentifierAvailabilityRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/me/identifiers/check-availability"), request);
        return UAuthResultMapper.FromJson<UserIdentifierAvailabilityResult>(raw);
    }

    public async Task<UAuthResult> RestoreMyAsync(RestoreUserIdentifierRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/me/identifiers/restore"), request, UAuthRequestAuthentication.Recoverable);
        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(new UAuthStateEventArgsEmpty(UAuthStateEvent.IdentifiersChanged, _options.StateEvents.HandlingMode));
        }

        return result;
    }

    public async Task<UAuthResult> RestoreUserAsync(UserKey userKey, RestoreUserIdentifierRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/identifiers/restore"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.From(raw);
    }

    public async Task<UAuthResult> PurgeUserAsync(UserKey userKey, PurgeUserIdentifierRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/identifiers/purge"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.From(raw);
    }
}
