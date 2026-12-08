using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Events;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Users.Contracts;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Client.Services;

internal sealed class UAuthUserClient : IUserClient
{
    private readonly IUAuthRequestClient _request;
    private readonly IUAuthClientEvents _events;
    private readonly UAuthClientOptions _options;

    public UAuthUserClient(IUAuthRequestClient request, IUAuthClientEvents events, IOptions<UAuthClientOptions> options)
    {
        _request = request;
        _events = events;
        _options = options.Value;
    }

    private string Url(string path) => UAuthUrlBuilder.Build(_options.Endpoints.BasePath, path, _options.MultiTenant);

    public async Task<UAuthResult<UserView>> GetMeAsync(GetProfileRequest? request = null)
    {
        request ??= new GetProfileRequest();
        var raw = await _request.SendJsonAsync(Url("/me/profile/get"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<UserView>(raw);
    }

    public async Task<UAuthResult> UpdateMyProfileAsync(UpdateProfileRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/me/profile/update"), request, UAuthRequestAuthentication.Recoverable);
        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(
                new UAuthStateEventArgs<UpdateProfileRequest>(UAuthStateEvent.ProfileChanged, _options.StateEvents.HandlingMode, request));
        }

        return result;
    }

    public async Task<UAuthResult> DeleteMeAsync()
    {
        var raw = await _request.SendJsonAsync(Url("/me/delete"), null, UAuthRequestAuthentication.Recoverable);
        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(new UAuthStateEventArgsEmpty(UAuthStateEvent.UserDeleted, UAuthStateEventHandlingMode.Patch));
        }

        return result;
    }

    public async Task<UAuthResult<PagedResult<UserSummary>>> QueryAsync(UserQuery query)
    {
        query ??= new UserQuery();
        var raw = await _request.SendJsonAsync(Url("/admin/users/query"), query, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<PagedResult<UserSummary>>(raw);
    }

    public async Task<UAuthResult<IReadOnlyList<UserSummary>>> GetByKeysAsync(IReadOnlyCollection<UserKey> userKeys)
    {
        ArgumentNullException.ThrowIfNull(userKeys);

        var request = new GetUsersByKeysRequest
        {
            UserKeys = userKeys.ToArray()
        };

        var raw = await _request.SendJsonAsync(Url("/admin/users/get-by-keys"), request, UAuthRequestAuthentication.Recoverable);

        return UAuthResultMapper.FromJson<IReadOnlyList<UserSummary>>(raw);
    }

    public async Task<UAuthResult<PagedResult<UserProfileInfo>>> GetMyProfilesAsync(UserProfileQuery? query = null)
    {
        query ??= new UserProfileQuery();
        var raw = await _request.SendJsonAsync(Url("/me/profile/list"), query, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<PagedResult<UserProfileInfo>>(raw);
    }

    public async Task<UAuthResult> CreateMyProfileAsync(CreateProfileRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/me/profile/create"), request, UAuthRequestAuthentication.Recoverable);

        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(
                new UAuthStateEventArgs<CreateProfileRequest>(UAuthStateEvent.ProfileChanged, _options.StateEvents.HandlingMode, request));
        }

        return result;
    }

    public async Task<UAuthResult<PagedResult<UserProfileInfo>>> GetUserProfilesAsync(UserKey userKey, UserProfileQuery? query = null)
    {
        query ??= new UserProfileQuery();
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/profile/list"), query, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<PagedResult<UserProfileInfo>>(raw);
    }

    public async Task<UAuthResult> CreateUserProfileAsync(UserKey userKey, CreateProfileRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/profile/create"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.From(raw);
    }

    public async Task<UAuthResult<UserCreateResult>> CreateAsync(CreateUserRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/users/create"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<UserCreateResult>(raw);
    }

    public async Task<UAuthResult> DeleteMyProfileAsync(DeleteProfileRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/me/profile/delete"), request, UAuthRequestAuthentication.Recoverable);

        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(
                new UAuthStateEventArgs<ProfileKey>(UAuthStateEvent.ProfileChanged, _options.StateEvents.HandlingMode, request.ProfileKey));
        }

        return result;
    }

    public async Task<UAuthResult> DeleteUserProfileAsync(UserKey userKey, DeleteProfileRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/profile/delete"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.From(raw);
    }

    public async Task<UAuthResult<UserCreateResult>> CreateAsAdminAsync(CreateUserRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/admin/users/create"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<UserCreateResult>(raw);
    }

    public async Task<UAuthResult<UserStatusChangeResult>> ChangeMyStatusAsync(ChangeUserStatusSelfRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/me/status"), request, UAuthRequestAuthentication.Recoverable);
        var result = UAuthResultMapper.FromJson<UserStatusChangeResult>(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(
                new UAuthStateEventArgs<ChangeUserStatusSelfRequest>(UAuthStateEvent.ProfileChanged, _options.StateEvents.HandlingMode, request));
        }

        return result;
    }

    public async Task<UAuthResult<UserStatusChangeResult>> ChangeUserStatusAsync(UserKey userKey, ChangeUserStatusAdminRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/status"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<UserStatusChangeResult>(raw);
    }

    public async Task<UAuthResult<UserDeleteResult>> DeleteUserAsync(UserKey userKey)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/delete"), null, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<UserDeleteResult>(raw);
    }

    public async Task<UAuthResult<UserView>> GetUserAsync(UserKey userKey, GetProfileRequest? request = null)
    {
        request = request ?? new GetProfileRequest();
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/profile/get"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<UserView>(raw);
    }

    public async Task<UAuthResult> UpdateUserProfileAsync(UserKey userKey, UpdateProfileRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/profile/update"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.From(raw);
    }


    public async Task<UAuthResult<AuthenticationLockoutInfo>> GetAuthenticationLockoutAsync(UserKey userKey, LockoutQueryRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/authentication/lockout/get"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<AuthenticationLockoutInfo>(raw);
    }

    public async Task<UAuthResult<AuthenticationUnlockResult>> UnlockAuthenticationAsync(UserKey userKey, UnlockAuthenticationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/authentication/unlock"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.FromJson<AuthenticationUnlockResult>(raw);
    }

    public async Task<UAuthResult> RestoreUserAsync(UserKey userKey)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/restore"), null, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.From(raw);
    }

    public async Task<UAuthResult> PurgeUserAsync(UserKey userKey)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/purge"), null, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.From(raw);
    }

    public async Task<UAuthResult> RestoreMyProfileAsync(RestoreProfileRequest request)
    {
        var raw = await _request.SendJsonAsync(Url("/me/profile/restore"), request, UAuthRequestAuthentication.Recoverable);

        var result = UAuthResultMapper.From(raw);

        if (result.IsSuccess)
        {
            await _events.PublishAsync(new UAuthStateEventArgsEmpty(UAuthStateEvent.ProfileChanged, _options.StateEvents.HandlingMode));
        }

        return result;
    }

    public async Task<UAuthResult> RestoreUserProfileAsync(UserKey userKey, RestoreProfileRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/profile/restore"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.From(raw);
    }

    public async Task<UAuthResult> PurgeUserProfileAsync(UserKey userKey, PurgeProfileRequest request)
    {
        var raw = await _request.SendJsonAsync(Url($"/admin/users/{userKey.Value}/profile/purge"), request, UAuthRequestAuthentication.Recoverable);
        return UAuthResultMapper.From(raw);
    }
}
