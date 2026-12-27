using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Client.Services;

/// <summary>
/// Provides session and device management operations for the current user or administrators.
/// </summary>
/// <remarks>
/// <para>
/// This client exposes the session model of UltimateAuth, which is based on:
/// <list type="bullet">
/// <item><description><b>Root</b>: Represents the user's global session authority.</description></item>
/// <item><description><b>Chain</b>: Represents a device or client context.</description></item>
/// <item><description><b>Session</b>: Represents an individual authentication instance.</description></item>
/// </list>
/// </para>
///
/// <para>
/// Key capabilities:
/// <list type="bullet">
/// <item><description>List active sessions (by device)</description></item>
/// <item><description>Inspect session details</description></item>
/// <item><description>Revoke sessions at different levels (session, chain, root)</description></item>
/// </list>
/// </para>
///
/// <para>
/// Important:
/// <list type="bullet">
/// <item><description>Revoking is different with logout. Revoke removes trust on device and new login creates a new chain instead of continue on current.</description></item>
/// <item><description>Revoking a root is the ultimate tool which should use on security-critital situations.</description></item>
/// <item><description>Session state is server-controlled and may expire independently.</description></item>
/// <item><description>Administrative methods require elevated permissions.</description></item>
/// </list>
/// </para>
/// </remarks>
public interface ISessionClient
{
    /// <summary>
    /// Retrieves chains (devices) summary for the current user.
    /// </summary>
    /// <remarks>
    /// Each chain represents a device or client context.
    /// </remarks>
    /// <param name="request">Optional paging settings for the session chains.</param>
    /// <returns>A page of session chain summaries for the current user.</returns>
    Task<UAuthResult<PagedResult<SessionChainSummary>>> GetMyChainsAsync(PageRequest? request = null);

    /// <summary>
    /// Retrieves detailed information about a specific session chain.
    /// </summary>
    /// <remarks>
    /// Includes session history and device-related information.
    /// </remarks>
    /// <param name="chainId">The identifier of the current user's session chain.</param>
    /// <returns>The chain details and session history, when found.</returns>
    Task<UAuthResult<SessionChainDetail>> GetMyChainDetailAsync(SessionChainId chainId);

    /// <summary>
    /// Revokes a specific session chain (device).
    /// </summary>
    /// <remarks>
    /// This logs out the user from the specified device.
    /// </remarks>
    /// <param name="chainId">The identifier of the current user's chain to revoke.</param>
    /// <returns>The chain revocation outcome and any returned revocation details.</returns>
    Task<UAuthResult<RevokeResult>> RevokeMyChainAsync(SessionChainId chainId);

    /// <summary>
    /// Revokes all session chains except the current one.
    /// </summary>
    /// <remarks>
    /// Useful for "log out from other devices" scenarios.
    /// </remarks>
    /// <returns>The outcome of revoking the current user's other chains.</returns>
    Task<UAuthResult> RevokeMyOtherChainsAsync();

    /// <summary>
    /// Revokes all session chains for the current user.
    /// </summary>
    /// <remarks>
    /// This logs out the user from all devices with clearing all device trusts.
    /// </remarks>
    /// <returns>The outcome of revoking all chains for the current user.</returns>
    Task<UAuthResult> RevokeAllMyChainsAsync();


    /// <summary>
    /// Retrieves session chains (devices) for a specific user.
    /// </summary>
    /// <remarks>
    /// Requires administrative privileges.
    /// </remarks>
    /// <param name="userKey">The key of the user whose chains to retrieve.</param>
    /// <param name="request">Optional paging settings for the session chains.</param>
    /// <returns>A page of session chain summaries for the specified user.</returns>
    Task<UAuthResult<PagedResult<SessionChainSummary>>> GetUserChainsAsync(UserKey userKey, PageRequest? request = null);

    /// <summary>
    /// Retrieves detailed session chain information for a specific user.
    /// </summary>
    /// <param name="userKey">The key of the user who owns the chain.</param>
    /// <param name="chainId">The identifier of the chain to retrieve.</param>
    /// <returns>The chain details and session history, when found.</returns>
    Task<UAuthResult<SessionChainDetail>> GetUserChainDetailAsync(UserKey userKey, SessionChainId chainId);

    /// <summary>
    /// Revokes a specific session instance for a user.
    /// </summary>
    /// <remarks>
    /// This invalidates a single session without affecting the entire device (chain).
    /// </remarks>
    /// <param name="userKey">The key of the user who owns the session.</param>
    /// <param name="sessionId">The identifier of the session to revoke.</param>
    /// <returns>The outcome of revoking the specified session.</returns>
    Task<UAuthResult> RevokeUserSessionAsync(UserKey userKey, AuthSessionId sessionId);

    /// <summary>
    /// Revokes a session chain (device) for a user.
    /// </summary>
    /// <param name="userKey">The key of the user who owns the chain.</param>
    /// <param name="chainId">The identifier of the chain to revoke.</param>
    /// <returns>The chain revocation outcome and any returned revocation details.</returns>
    Task<UAuthResult<RevokeResult>> RevokeUserChainAsync(UserKey userKey, SessionChainId chainId);

    /// <summary>
    /// Revokes the root session for a user.
    /// </summary>
    /// <remarks>
    /// This invalidates all sessions and chains for the user.
    /// </remarks>
    /// <param name="userKey">The key of the user whose root session should be revoked.</param>
    /// <returns>The outcome of revoking the root session.</returns>
    Task<UAuthResult> RevokeUserRootAsync(UserKey userKey);

    /// <summary>
    /// Revokes all session chains (devices) for a user.
    /// </summary>
    /// <remarks>
    /// Equivalent to logging the user out from all devices.
    /// </remarks>
    /// <param name="userKey">The key of the user whose chains should all be revoked.</param>
    /// <returns>The outcome of revoking all chains for the specified user.</returns>
    Task<UAuthResult> RevokeAllUserChainsAsync(UserKey userKey);
}
