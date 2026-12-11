using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Abstractions;

/// <summary>
/// Runtime, read-only user access for authentication flows.
/// Not a domain store.
/// </summary>
public interface IUserRuntimeStateProvider
{
    Task<UserRuntimeRecord?> GetAsync(TenantKey tenant, UserKey userKey, CancellationToken ct = default);

    /// <summary>
    /// Acquires an authentication issuance fence for the user within the current atomic execution scope.
    /// </summary>
    /// <remarks>
    /// The fence must prevent concurrent lifecycle invalidation until the current atomic execution completes.
    ///
    /// Returns false when the user does not exist, is deleted, cannot authenticate or has a different security version.
    ///
    /// Implementations must not silently fall back to a non-atomic runtime state read.
    /// </remarks>
    Task<bool> TryAcquireAuthenticationFenceAsync(TenantKey tenant, UserKey userKey, long expectedSecurityVersion, CancellationToken ct = default);
}
