using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Users.Contracts;

namespace CodeBeam.UltimateAuth.Client.Services;

/// <summary>
/// Provides operations for managing user identifiers such as email, username, and phone.
/// </summary>
/// <remarks>
/// <para>
/// Identifiers represent login and contact points for a user (e.g., email, username, phone).
/// Each identifier has a type, value, and verification state.
/// </para>
///
/// <para>
/// Key capabilities:
/// <list type="bullet">
/// <item><description>Add, update, and delete identifiers</description></item>
/// <item><description>Mark identifiers as primary</description></item>
/// <item><description>Verify identifiers (e.g., email or phone verification)</description></item>
/// </list>
/// </para>
///
/// <para>
/// Important:
/// <list type="bullet">
/// <item><description>Identifier values are normalized and must be unique per tenant.</description></item>
/// <item><description>Only one primary identifier per type is allowed.</description></item>
/// <item><description>Verification is required for sensitive operations depending on policy.</description></item>
/// <item><description>Self methods operate on the current user; user methods require administrative privileges.</description></item>
/// </list>
/// </para>
/// </remarks>
public interface IUserIdentifierClient
{
    /// <summary>
    /// Retrieves identifiers of the current user.
    /// </summary>
    /// <param name="request">The optional filters and paging settings for the identifier query.</param>
    /// <returns>A page of the current user's identifiers.</returns>
    Task<UAuthResult<PagedResult<UserIdentifierInfo>>> GetMyAsync(UserIdentifierQuery? request = null);

    /// <summary>
    /// Adds a new identifier to the current user.
    /// </summary>
    /// <remarks>
    /// The identifier must be unique within the tenant.
    /// </remarks>
    /// <param name="request">The identifier type and value to add.</param>
    /// <returns>The outcome of adding the identifier to the current user.</returns>
    Task<UAuthResult> AddMyAsync(AddUserIdentifierRequest request);

    /// <summary>
    /// Updates an existing identifier of the current user.
    /// </summary>
    /// <remarks>
    /// May require re-verification depending on the change.
    /// </remarks>
    /// <param name="request">The identifier to update and its requested changes.</param>
    /// <returns>The outcome of updating the current user's identifier.</returns>
    Task<UAuthResult> UpdateMyAsync(UpdateUserIdentifierRequest request);

    /// <summary>
    /// Marks an identifier as primary for the current user.
    /// </summary>
    /// <remarks>
    /// Only one primary identifier per type is allowed.
    /// </remarks>
    /// <param name="request">The identifier to designate as primary.</param>
    /// <returns>The outcome of setting the primary identifier.</returns>
    Task<UAuthResult> SetMyPrimaryAsync(SetPrimaryUserIdentifierRequest request);

    /// <summary>
    /// Removes the primary designation from an identifier.
    /// </summary>
    /// <remarks>
    /// At least one primary identifier may be required depending on system policy.
    /// </remarks>
    /// <param name="request">The identifier whose primary designation should be removed.</param>
    /// <returns>The outcome of removing the primary designation.</returns>
    Task<UAuthResult> UnsetMyPrimaryAsync(UnsetPrimaryUserIdentifierRequest request);

    /// <summary>
    /// Verifies an identifier of the current user.
    /// </summary>
    /// <remarks>
    /// Typically used for email or phone verification flows.
    /// </remarks>
    /// <param name="request">The identifier and verification information to submit.</param>
    /// <returns>The outcome of verifying the current user's identifier.</returns>
    Task<UAuthResult> VerifyMyAsync(VerifyUserIdentifierRequest request);

    /// <summary>
    /// Deletes an identifier of the current user.
    /// </summary>
    /// <remarks>
    /// Primary identifiers may need to be reassigned before deletion.
    /// </remarks>
    /// <param name="request">The identifier to delete from the current user.</param>
    /// <returns>The outcome of deleting the identifier.</returns>
    Task<UAuthResult> DeleteMyAsync(DeleteUserIdentifierRequest request);


    /// <summary>
    /// Retrieves identifiers of a specific user.
    /// </summary>
    /// <param name="userKey">The key of the user whose identifiers to retrieve.</param>
    /// <param name="request">The optional filters and paging settings for the identifier query.</param>
    /// <returns>A page of the specified user's identifiers.</returns>
    Task<UAuthResult<PagedResult<UserIdentifierInfo>>> GetUserAsync(UserKey userKey, UserIdentifierQuery? request = null);

    /// <summary>
    /// Adds an identifier to a specific user.
    /// </summary>
    /// <param name="userKey">The key of the user receiving the identifier.</param>
    /// <param name="request">The identifier type and value to add.</param>
    /// <returns>The outcome of adding the identifier.</returns>
    Task<UAuthResult> AddUserAsync(UserKey userKey, AddUserIdentifierRequest request);

    /// <summary>
    /// Updates an identifier of a specific user.
    /// </summary>
    /// <param name="userKey">The key of the user who owns the identifier.</param>
    /// <param name="request">The identifier to update and its requested changes.</param>
    /// <returns>The outcome of updating the identifier.</returns>
    Task<UAuthResult> UpdateUserAsync(UserKey userKey, UpdateUserIdentifierRequest request);

    /// <summary>
    /// Marks an identifier as primary for a specific user.
    /// </summary>
    /// <param name="userKey">The key of the user who owns the identifier.</param>
    /// <param name="request">The identifier to designate as primary.</param>
    /// <returns>The outcome of setting the user's primary identifier.</returns>
    Task<UAuthResult> SetUserPrimaryAsync(UserKey userKey, SetPrimaryUserIdentifierRequest request);

    /// <summary>
    /// Removes the primary designation from an identifier of a specific user.
    /// </summary>
    /// <param name="userKey">The key of the user who owns the identifier.</param>
    /// <param name="request">The identifier whose primary designation should be removed.</param>
    /// <returns>The outcome of removing the user's primary designation.</returns>
    Task<UAuthResult> UnsetUserPrimaryAsync(UserKey userKey, UnsetPrimaryUserIdentifierRequest request);

    /// <summary>
    /// Verifies an identifier for a specific user.
    /// </summary>
    /// <param name="userKey">The key of the user who owns the identifier.</param>
    /// <param name="request">The identifier and verification information to submit.</param>
    /// <returns>The outcome of verifying the user's identifier.</returns>
    Task<UAuthResult> VerifyUserAsync(UserKey userKey, VerifyUserIdentifierRequest request);

    /// <summary>
    /// Deletes an identifier of a specific user.
    /// </summary>
    /// <param name="userKey">The key of the user who owns the identifier.</param>
    /// <param name="request">The identifier to delete.</param>
    /// <returns>The outcome of deleting the user's identifier.</returns>
    Task<UAuthResult> DeleteUserAsync(UserKey userKey, DeleteUserIdentifierRequest request);

    /// <summary>
    /// Checks the availability of a user identifier (e.g., email, username, phone) for registration or assignment.
    /// </summary>
    /// <param name="request">The identifier type and value to check.</param>
    /// <returns>The server's availability result for the specified identifier.</returns>
    Task<UAuthResult<UserIdentifierAvailabilityResult>> CheckAvailabilityAsync(CheckUserIdentifierAvailabilityRequest request);

    /// <summary>
    /// Restores the current user's identifier.
    /// </summary>
    /// <param name="request">The identifier restoration request.</param>
    /// <returns>A task that represents the asynchronous operation and contains the restoration result.</returns>
    Task<UAuthResult> RestoreMyAsync(RestoreUserIdentifierRequest request);

    /// <summary>
    /// Restores a user identifier.
    /// </summary>
    /// <param name="userKey">The key of the user to restore.</param>
    /// <param name="request">The restore user identifier request.</param>
    /// <returns>A task that represents the asynchronous operation. The task result contains the result of restoring the user.</returns>
    Task<UAuthResult> RestoreUserAsync(UserKey userKey, RestoreUserIdentifierRequest request);

    /// <summary>
    /// Purges the specified user's identifier.
    /// </summary>
    /// <param name="userKey">The key identifying the user to purge.</param>
    /// <param name="request">The purge identifier request containing the data to remove.</param>
    /// <returns>A task that represents the asynchronous operation. The result contains the purge outcome.</returns>
    Task<UAuthResult> PurgeUserAsync(UserKey userKey, PurgeUserIdentifierRequest request);
}
