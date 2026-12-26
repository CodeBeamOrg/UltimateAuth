using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Credentials.Contracts;

namespace CodeBeam.UltimateAuth.Client.Services;

/// <summary>
/// Provides credential management operations such as password creation, update, revocation, and reset flows.
/// </summary>
/// <remarks>
/// <para>
/// This client handles both self-service and administrative credential operations.
/// </para>
///
/// <para>
/// Key capabilities:
/// <list type="bullet">
/// <item><description>Credential creation and update</description></item>
/// <item><description>Credential revocation</description></item>
/// <item><description>Credential reset flows (begin/complete)</description></item>
/// </list>
/// </para>
///
/// <para>
/// Important:
/// <list type="bullet">
/// <item><description>Reset operations are typically multi-step (begin → complete).</description></item>
/// <item><description>Self methods operate on the current authenticated user.</description></item>
/// <item><description>User methods require administrative privileges.</description></item>
/// <item><description>Credential changes may invalidate active sessions depending on security policy.</description></item>
/// </list>
/// </para>
/// </remarks>
public interface ICredentialClient
{
    /// <summary>
    /// Adds a new credential for the current user.
    /// </summary>
    /// <remarks>
    /// Typically used for initial password setup or adding alternative credentials.
    /// </remarks>
    /// <param name="request">The new credential and its creation data.</param>
    /// <returns>The outcome and details of the credential addition.</returns>
    Task<UAuthResult<CredentialAddResult>> AddMyAsync(AddCredentialRequest request);

    /// <summary>
    /// Changes the credential of the current user.
    /// </summary>
    /// <remarks>
    /// May require the current credential for verification depending on policy.
    /// </remarks>
    /// <param name="request">The credential change data and any required current credential proof.</param>
    /// <returns>The outcome and details of the credential change.</returns>
    Task<UAuthResult<CredentialChangeResult>> ChangeMyAsync(ChangeCredentialRequest request);

    /// <summary>
    /// Revokes the current user's credential.
    /// </summary>
    /// <remarks>
    /// Revocation may invalidate active sessions.
    /// </remarks>
    /// <param name="request">The credential to revoke for the current user.</param>
    /// <returns>The outcome of revoking the credential.</returns>
    Task<UAuthResult> RevokeMyAsync(RevokeCredentialRequest request);

    /// <summary>
    /// Starts the credential reset process for the current user.
    /// </summary>
    /// <remarks>
    /// This typically issues a verification step (e.g., email or OTP).
    /// </remarks>
    /// <param name="request">The information needed to request a credential reset.</param>
    /// <returns>The outcome of initiating the reset and any returned reset flow information.</returns>
    Task<UAuthResult<CredentialBeginResetResult>> BeginResetAsync(BeginResetCredentialRequest request);

    /// <summary>
    /// Completes the credential reset process for the current user.
    /// </summary>
    /// <remarks>
    /// Must be called after a successful <see cref="BeginResetAsync"/>.
    /// </remarks>
    /// <param name="request">The reset proof and replacement credential data.</param>
    /// <returns>The outcome of completing the credential reset.</returns>
    Task<UAuthResult<CredentialActionResult>> CompleteResetAsync(CompleteResetCredentialRequest request);


    /// <summary>
    /// Adds a credential for a specific user.
    /// </summary>
    /// <remarks>
    /// Requires administrative privileges.
    /// </remarks>
    /// <param name="userKey">The key of the user receiving the credential.</param>
    /// <param name="request">The new credential and its creation data.</param>
    /// <returns>The outcome and details of the credential addition.</returns>
    Task<UAuthResult<CredentialAddResult>> AddUserAsync(UserKey userKey, AddCredentialRequest request);

    /// <summary>
    /// Changes the credential of a specific user.
    /// </summary>
    /// <remarks>
    /// Typically used for administrative resets or overrides.
    /// </remarks>
    /// <param name="userKey">The key of the user whose credential is changing.</param>
    /// <param name="request">The credential change data.</param>
    /// <returns>The outcome and details of the credential change.</returns>
    Task<UAuthResult<CredentialChangeResult>> ChangeUserAsync(UserKey userKey, ChangeCredentialRequest request);

    /// <summary>
    /// Revokes a credential for a specific user.
    /// </summary>
    /// <param name="userKey">The key of the user who owns the credential.</param>
    /// <param name="request">The credential to revoke.</param>
    /// <returns>The outcome of revoking the credential.</returns>
    Task<UAuthResult> RevokeUserAsync(UserKey userKey, RevokeCredentialRequest request);

    /// <summary>
    /// Starts the credential reset process for a specific user.
    /// </summary>
    /// <param name="userKey">The key of the user whose credential reset is requested.</param>
    /// <param name="request">The information needed to initiate the reset.</param>
    /// <returns>The outcome of initiating the reset and any returned reset flow information.</returns>
    Task<UAuthResult<CredentialBeginResetResult>> BeginResetUserAsync(UserKey userKey, BeginResetCredentialRequest request);

    /// <summary>
    /// Completes the credential reset process for a specific user.
    /// </summary>
    /// <param name="userKey">The key of the user whose credential reset is being completed.</param>
    /// <param name="request">The reset proof and replacement credential data.</param>
    /// <returns>The outcome of completing the credential reset.</returns>
    Task<UAuthResult<CredentialActionResult>> CompleteResetUserAsync(UserKey userKey, CompleteResetCredentialRequest request);

    /// <summary>
    /// Deletes a credential associated with a specific user.
    /// </summary>
    /// <remarks>
    /// Soft-deletes the credential while preserving its data for potential restoration.
    /// </remarks>
    /// <param name="userKey">The key of the user who owns the credential.</param>
    /// <param name="request">The credential to delete.</param>
    /// <returns>The outcome of deleting the credential.</returns>
    Task<UAuthResult> DeleteUserAsync(UserKey userKey, DeleteCredentialRequest request);


    /// <summary>
    /// Retrieves the effective public password policy for the current tenant and application profile.
    /// </summary>
    /// <remarks>
    /// Available without authentication when the server exposes the credentials endpoints.
    /// The response contains no password history or user data.
    /// </remarks>
    /// <param name="ct">A token that cancels the password policy request.</param>
    /// <returns>The published password policy on success, or details of a failed request.</returns>
    Task<UAuthResult<UAuthPasswordPolicyInfo>> GetPasswordPolicyAsync(CancellationToken ct = default);

    /// <summary>
    /// Restores a soft-deleted credential associated with the specified user.
    /// </summary>
    /// <remarks>
    /// Restoration does not reverse credential revocation.
    /// </remarks>
    /// <param name="userKey">The key of the user who owns the credential.</param>
    /// <param name="request">The deleted credential to restore.</param>
    /// <returns>The outcome of restoring the credential.</returns>
    Task<UAuthResult> RestoreUserAsync(UserKey userKey ,RestoreCredentialRequest request);

    /// <summary>
    /// Purges the credential for a user.
    /// </summary>
    /// <param name="userKey">The key identifying the user.</param>
    /// <param name="request">The credentials and options to purge.</param>
    /// <returns>A task representing the asynchronous operation; the result contains the outcome of the purge operation.</returns>
    Task<UAuthResult> PurgeUserAsync(UserKey userKey, PurgeCredentialRequest request);
}
