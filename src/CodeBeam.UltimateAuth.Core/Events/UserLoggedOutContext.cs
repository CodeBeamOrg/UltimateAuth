using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Describes completion of an explicit logout command with authoritative authentication proof.</summary>
/// <remarks>
/// PureOpaque, Hybrid, and SemiHybrid complete a session-lineage logout command. PureJwt completes
/// a refresh-family revocation command. Completion does not prove a new state transition or revoke
/// previously issued stateless access tokens immediately. An enclosing transaction may still be pending.
/// HTTP cookie deletion, bulk and administrative logout, and automatic invalidation are separate.
/// </remarks>
public sealed class UserLoggedOutContext : IAuthEventContext
{
    /// <summary>Creates an observation of a completed explicit logout command.</summary>
    public UserLoggedOutContext(AuthEventMetadata metadata, TenantKey tenant, UserKey subjectUserKey, UAuthMode effectiveMode)
    {
        AuthEventArguments.Validate(metadata, tenant, subjectUserKey);
        AuthEventArguments.ValidateEnum(effectiveMode, nameof(effectiveMode));
        Metadata = metadata;
        Tenant = tenant;
        SubjectUserKey = subjectUserKey;
        EffectiveMode = effectiveMode;
    }

    /// <inheritdoc />
    public AuthEventMetadata Metadata { get; }

    /// <summary>Gets the resolved tenant of the logout operation.</summary>
    public TenantKey Tenant { get; }

    /// <summary>Gets the subject bound to the validated session or refresh proof.</summary>
    public UserKey SubjectUserKey { get; }

    /// <summary>Gets the effective authentication mode of the initiating flow.</summary>
    public UAuthMode EffectiveMode { get; }
}
