using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;

namespace CodeBeam.UltimateAuth.Users;

/// <summary>
/// Optional integration point for reacting to user lifecycle events.
/// Implemented by plugin domains (Credentials, Authorization, Audit, etc).
/// </summary>
public interface IUserLifecycleIntegration
{
    Task OnUserCreatedAsync(TenantKey tenant, UserKey userKey, object request, UAuthApplicationProfile applicationProfile, CancellationToken ct = default);

    Task OnUserDeletedAsync(TenantKey tenant, UserKey userKey, DeleteMode mode, CancellationToken ct = default);

    /// <summary>
    /// Invoked when a soft-deleted user is restored.
    /// Must not reverse previous security revocations.
    /// </summary>
    Task OnUserRestoredAsync(TenantKey tenant, UserKey userKey, CancellationToken ct = default)
    {
        return Task.CompletedTask;
    }

    /// <summary>
    /// Invoked before a soft-deleted user is permanently purged.
    /// Implementations must remove user-owned data according to their domain's lifecycle rules.
    /// </summary>
    Task OnUserPurgingAsync(TenantKey tenant, UserKey userKey, CancellationToken ct = default);
}
