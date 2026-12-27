using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Users.Contracts;

namespace CodeBeam.UltimateAuth.Client.Services;

// TODO: Add patch semantics for profile updates.

/// <summary>
/// Provides user management and profile operations for both self-service and administrative scenarios.
/// </summary>
/// <remarks>
/// <para>
/// This client handles user lifecycle operations as well as profile management.
/// </para>
///
/// <para>
/// UltimateAuth supports <b>multi-identifier</b> and <b>multi-profile</b> per user:
/// <list type="bullet">
/// <item><description>Each user can have multiple profiles (e.g., "default", "business"). You can enable it with server options.</description></item>
/// <item><description>Profile selection is controlled via <see cref="GetProfileRequest"/>.</description></item>
/// <item><description>If no profile is specified, the default profile is used.</description></item>
/// </list>
/// </para>
///
/// <para>
/// Key capabilities:
/// <list type="bullet">
/// <item><description>User creation and deletion</description></item>
/// <item><description>User status management</description></item>
/// <item><description>Profile retrieval and updates</description></item>
/// <item><description>Multi-profile creation and deletion</description></item>
/// </list>
/// </para>
///
/// <para>
/// Important:
/// <list type="bullet">
/// <item><description>Self methods operate on the current authenticated user.</description></item>
/// <item><description>Admin methods require elevated permissions.</description></item>
/// <item><description>Deleting a user removes all associated profiles.</description></item>
/// <item><description>Default profile cannot be deleted.</description></item>
/// </list>
/// </para>
/// </remarks>
public interface IUserClient
{
    /// <summary>
    /// Queries users with filtering and pagination.
    /// </summary>
    /// <param name="query">The criteria and paging controls for the user query.</param>
    /// <returns>A page of user summaries matching the query on success.</returns>
    Task<UAuthResult<PagedResult<UserSummary>>> QueryAsync(UserQuery query);

    /// <summary>
    /// Retrieves summaries for multiple users by their stable user keys.
    /// </summary>
    /// <remarks>
    /// Requires permission for the administrative batch retrieval action. Missing or deleted users are omitted from the result.
    /// </remarks>
    /// <param name="userKeys">The user keys to look up.</param>
    /// <returns>The summaries found for the supplied keys.</returns>
    Task<UAuthResult<IReadOnlyList<UserSummary>>> GetByKeysAsync(IReadOnlyCollection<UserKey> userKeys);

    /// <summary>
    /// Creates a new user as the current user context.
    /// </summary>
    /// <remarks>
    /// Behavior may vary depending on client permissions and configuration.
    /// Self creation may be allowed or restricted based on server settings.
    /// </remarks>
    /// <param name="request">The user creation data for self-registration.</param>
    /// <returns>The creation outcome and the new user's details on success.</returns>
    Task<UAuthResult<UserCreateResult>> CreateAsync(CreateUserRequest request);

    /// <summary>
    /// Creates a new user with administrative privileges.
    /// </summary>
    /// <param name="request">The user creation data for the administrative operation.</param>
    /// <returns>The creation outcome and the new user's details on success.</returns>
    Task<UAuthResult<UserCreateResult>> CreateAsAdminAsync(CreateUserRequest request);

    /// <summary>
    /// Changes the status of the current user.
    /// </summary>
    /// <param name="request">The requested lifecycle status change for the current user.</param>
    /// <returns>The outcome and resulting user status on success.</returns>
    Task<UAuthResult<UserStatusChangeResult>> ChangeMyStatusAsync(ChangeUserStatusSelfRequest request);

    /// <summary>
    /// Changes the status of a specific user.
    /// </summary>
    /// <param name="userKey">The key of the user whose status should change.</param>
    /// <param name="request">The requested administrative lifecycle status change.</param>
    /// <returns>The outcome and resulting user status on success.</returns>
    Task<UAuthResult<UserStatusChangeResult>> ChangeUserStatusAsync(UserKey userKey, ChangeUserStatusAdminRequest request);

    /// <summary>
    /// Deletes the current user. This is a soft-delete operation. Only administrators can restore deleted users or permanently removes soft deleted users.
    /// </summary>
    /// <remarks>
    /// This operation removes all associated profiles and sessions.
    /// </remarks>
    /// <returns>The outcome of deleting the current user.</returns>
    Task<UAuthResult> DeleteMeAsync();

    /// <summary>
    /// Deletes a specific user.
    /// </summary>
    /// <param name="userKey">The key of the user to delete.</param>
    /// <returns>The deletion outcome and the user deletion details on success.</returns>
    Task<UAuthResult<UserDeleteResult>> DeleteUserAsync(UserKey userKey);


    /// <summary>
    /// Retrieves the current user's profile.
    /// </summary>
    /// <remarks>
    /// If <paramref name="request"/> is null, the default profile is returned.
    /// </remarks>
    /// <param name="request">The optional profile selection for the current user.</param>
    /// <returns>The current user's selected profile and associated user information.</returns>
    Task<UAuthResult<UserView>> GetMeAsync(GetProfileRequest? request = null);

    /// <summary>
    /// Gets the user profiles associated with the current user.
    /// </summary>
    /// <param name="query">The optional query used to filter and page the user profiles.</param>
    /// <returns>A task that represents the asynchronous operation. The result contains the paged user profiles.</returns>
    Task<UAuthResult<PagedResult<UserProfileInfo>>> GetMyProfilesAsync(UserProfileQuery? query = null);

    /// <summary>
    /// Updates a profile of the currently authenticated user.
    /// </summary>
    /// <remarks>
    /// This operation replaces all editable profile fields.
    /// Null values clear the corresponding existing values.
    /// Omitted JSON properties are treated as null.
    ///
    /// The target profile is selected using
    /// <see cref="UpdateProfileRequest.ProfileKey"/>.
    /// If no profile key is specified, the default profile is updated.
    /// </remarks>
    /// <param name="request">The profile selection and fields to update.</param>
    /// <returns>The outcome of updating the current user's profile.</returns>
    Task<UAuthResult> UpdateMyProfileAsync(UpdateProfileRequest request);

    /// <summary>
    /// Creates a new profile for the current user.
    /// </summary>
    /// <remarks>
    /// Profile keys must be unique per user.
    /// Default profile is automatically created on user creation and cannot be duplicated.
    /// </remarks>
    /// <param name="request">The data for the new profile.</param>
    /// <returns>The outcome of creating the current user's profile.</returns>
    Task<UAuthResult> CreateMyProfileAsync(CreateProfileRequest request);

    /// <summary>
    /// Deletes a profile of the current user.
    /// </summary>
    /// <remarks>
    /// The default profile cannot be deleted.
    /// </remarks>
    /// <param name="request">The profile to delete from the current user.</param>
    /// <returns>The outcome of deleting the profile.</returns>
    Task<UAuthResult> DeleteMyProfileAsync(DeleteProfileRequest request);


    /// <summary>
    /// Retrieves a profile of a specific user.
    /// </summary>
    /// <param name="userKey">The key of the user whose profile to retrieve.</param>
    /// <param name="request">The optional profile selection.</param>
    /// <returns>The selected profile and associated information for the specified user.</returns>
    Task<UAuthResult<UserView>> GetUserAsync(UserKey userKey, GetProfileRequest? request = null);

    /// <summary>
    /// Gets user profiles matching the specified user key and query.
    /// </summary>
    /// <param name="userKey">The key identifying the user.</param>
    /// <param name="query">The query options used to filter and paginate the user profiles.</param>
    /// <returns>A task that represents the asynchronous operation. The task result contains the paged user profiles.</returns>
    Task<UAuthResult<PagedResult<UserProfileInfo>>> GetUserProfilesAsync(UserKey userKey, UserProfileQuery? query = null);

    /// <summary>
    /// Updates a profile of the specified user.
    /// </summary>
    /// <remarks>
    /// Requires permission to update the target user.
    /// This operation replaces all editable profile fields.
    /// Null values clear existing values, including values omitted
    /// from the JSON request.
    ///
    /// If no profile key is specified, the default profile is updated.
    /// </remarks>
    /// <param name="userKey">The key of the user whose profile is being updated.</param>
    /// <param name="request">The profile selection and fields to update.</param>
    /// <returns>The outcome of updating the user's profile.</returns>
    Task<UAuthResult> UpdateUserProfileAsync(UserKey userKey, UpdateProfileRequest request);

    /// <summary>
    /// Creates a profile for a specific user.
    /// </summary>
    /// <param name="userKey">The key of the user receiving the profile.</param>
    /// <param name="request">The data for the new profile.</param>
    /// <returns>The outcome of creating the user's profile.</returns>
    Task<UAuthResult> CreateUserProfileAsync(UserKey userKey, CreateProfileRequest request);

    /// <summary>
    /// Deletes a profile of a specific user.
    /// </summary>
    /// <param name="userKey">The key of the user who owns the profile.</param>
    /// <param name="request">The profile to delete.</param>
    /// <returns>The outcome of deleting the user's profile.</returns>
    Task<UAuthResult> DeleteUserProfileAsync(UserKey userKey, DeleteProfileRequest request);

    /// <summary>
    /// Retrieves the authentication lockout state of a target user.
    /// Requires administrative lockout inspection permission.
    /// </summary>
    /// <param name="userKey">The key of the user whose lockout state to inspect.</param>
    /// <param name="request">The lockout scope to query.</param>
    /// <returns>The current lockout information for the requested scope.</returns>
    Task<UAuthResult<AuthenticationLockoutInfo>> GetAuthenticationLockoutAsync(UserKey userKey, LockoutQueryRequest request);

    /// <summary>
    /// Clears an account-level or credential-factor lockout.
    /// Does not change user lifecycle status or revoke sessions.
    /// Requires administrative unlock permission.
    /// </summary>
    /// <param name="userKey">The key of the user whose authentication lockout should be cleared.</param>
    /// <param name="request">The lockout scope to unlock.</param>
    /// <returns>The unlock outcome and returned lockout details.</returns>
    Task<UAuthResult<AuthenticationUnlockResult>> UnlockAuthenticationAsync(UserKey userKey, UnlockAuthenticationRequest request);

    /// <summary>
    /// Restores the user identified by the specified user key.
    /// </summary>
    /// <param name="userKey">The key identifying the user to restore.</param>
    /// <returns>A task that represents the asynchronous restore operation. The result contains the outcome of the operation.</returns>
    Task<UAuthResult> RestoreUserAsync(UserKey userKey);

    /// <summary>
    /// Permanently removes all authentication data associated with a user.
    /// </summary>
    /// <param name="userKey">The key identifying the user to purge.</param>
    /// <returns>A task containing the result of the purge operation.</returns>
    Task<UAuthResult> PurgeUserAsync(UserKey userKey);

    /// <summary>
    /// Restores the current user's profile.
    /// </summary>
    /// <param name="request">The profile restoration request.</param>
    /// <returns>A task whose result indicates whether the profile was restored successfully.</returns>
    Task<UAuthResult> RestoreMyProfileAsync(RestoreProfileRequest request);

    /// <summary>
    /// Restores the user profile asynchronously.
    /// </summary>
    /// <param name="userKey">The key identifying the user.</param>
    /// <param name="request">The profile restoration data.</param>
    /// <returns>A task whose result contains the outcome of the profile restoration.</returns>
    Task<UAuthResult> RestoreUserProfileAsync(UserKey userKey, RestoreProfileRequest request);

    /// <summary>
    /// Permanently removes a user's profile.
    /// </summary>
    /// <param name="userKey">The key identifying the user whose profile will be purged.</param>
    /// <param name="request">The profile purge options.</param>
    /// <returns>A task that represents the asynchronous operation. The task result contains the outcome of the purge operation.</returns>
    Task<UAuthResult> PurgeUserProfileAsync(UserKey userKey, PurgeProfileRequest request);
}
