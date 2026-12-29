using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Describes a successful explicit session-lineage logout command.</summary>
/// <remarks>
/// The framework timestamps this occurrence after the command reports success. A command can succeed
/// without changing session state. An enclosing transaction may still be pending, and HTTP cookie
/// deletion occurs separately. Bulk logout, administrative revocation, JWT refresh-token logout, and
/// automatic invalidation do not publish this context.
/// </remarks>
public sealed class UserLoggedOutContext : IAuthEventContext
{
    /// <summary>Creates an observation of a successful explicit session-lineage logout command.</summary>
    public UserLoggedOutContext(AuthEventMetadata metadata, TenantKey tenant, UserKey flowUserKey, UAuthMode effectiveMode)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        Metadata = metadata;
        Tenant = tenant;
        FlowUserKey = flowUserKey;
        EffectiveMode = effectiveMode;
    }

    /// <inheritdoc />
    public AuthEventMetadata Metadata { get; }

    /// <summary>Gets the resolved tenant of the logout operation.</summary>
    public TenantKey Tenant { get; }

    /// <summary>Gets the user from the initiating authentication flow.</summary>
    /// <remarks>The command result does not independently establish the affected lineage owner.</remarks>
    public UserKey FlowUserKey { get; }

    /// <summary>Gets the effective authentication mode of the initiating flow.</summary>
    public UAuthMode EffectiveMode { get; }
}
