using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Users.Contracts;

namespace CodeBeam.UltimateAuth.Users.Reference;

public interface IUserApplicationService
{
    Task<UserView> GetMeAsync(AccessContext context, ProfileKey? profileKey = null, CancellationToken ct = default);
    Task<UserView> GetUserProfileAsync(AccessContext context, ProfileKey? profileKey = null, CancellationToken ct = default);

    Task<PagedResult<UserSummary>> QueryUsersAsync(AccessContext context, UserQuery query, CancellationToken ct = default);
    Task<IReadOnlyList<UserSummary>> GetUsersByKeysAsync(AccessContext context, IReadOnlyCollection<UserKey> userKeys, CancellationToken ct = default);
    Task<UserCreateResult> CreateUserAsync(AccessContext context, CreateUserRequest request, CancellationToken ct = default);

    Task<UserStatusChangeResult> ChangeUserStatusAsync(AccessContext context, object request, CancellationToken ct = default);

    Task<PagedResult<UserProfileInfo>> GetProfilesByUserAsync(AccessContext context, UserProfileQuery query, CancellationToken ct = default);
    Task CreateProfileAsync(AccessContext context, CreateProfileRequest request, CancellationToken ct = default);
    Task UpdateUserProfileAsync(AccessContext context, UpdateProfileRequest request, CancellationToken ct = default);
    Task DeleteProfileAsync(AccessContext context, ProfileKey profileKey, CancellationToken ct = default);

    Task<PagedResult<UserIdentifierInfo>> GetIdentifiersByUserAsync(AccessContext context, UserIdentifierQuery query, CancellationToken ct = default);

    Task<UserIdentifierInfo?> GetIdentifierAsync(AccessContext context, UserIdentifierType type, string value, CancellationToken ct = default);

    Task<bool> UserIdentifierExistsAsync(AccessContext context, UserIdentifierType type, string value, IdentifierExistenceScope scope = IdentifierExistenceScope.TenantPrimaryOnly, CancellationToken ct = default);

    Task AddUserIdentifierAsync(AccessContext context, AddUserIdentifierRequest request, CancellationToken ct = default);

    Task UpdateUserIdentifierAsync(AccessContext context, UpdateUserIdentifierRequest request, CancellationToken ct = default);

    Task SetPrimaryUserIdentifierAsync(AccessContext context, SetPrimaryUserIdentifierRequest request, CancellationToken ct = default);

    Task UnsetPrimaryUserIdentifierAsync(AccessContext context, UnsetPrimaryUserIdentifierRequest request, CancellationToken ct = default);

    Task VerifyUserIdentifierAsync(AccessContext context, VerifyUserIdentifierRequest request, CancellationToken ct = default);

    Task DeleteUserIdentifierAsync(AccessContext context, DeleteUserIdentifierRequest request, CancellationToken ct = default);
    Task<UserIdentifierAvailabilityResult> CheckIdentifierAvailabilityAsync(AccessContext context, CheckUserIdentifierAvailabilityRequest request, CancellationToken ct = default);

    Task DeleteMeAsync(AccessContext context, CancellationToken ct = default);
    Task<UserDeleteResult> DeleteUserAsync(AccessContext context, CancellationToken ct = default);

    Task RestoreUserAsync(AccessContext context, CancellationToken ct = default);
    Task PurgeUserAsync(AccessContext context, CancellationToken ct = default);
    Task RestoreProfileAsync(AccessContext context, ProfileKey profileKey, CancellationToken ct = default);
    Task PurgeProfileAsync(AccessContext context, ProfileKey profileKey, CancellationToken ct = default);
    Task RestoreUserIdentifierAsync(AccessContext context, Guid identifierId, CancellationToken ct = default);
    Task PurgeUserIdentifierAsync(AccessContext context, Guid identifierId, CancellationToken ct = default);
}
