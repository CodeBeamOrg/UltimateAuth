using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Describes successful server-side authentication issuance.</summary>
/// <remarks>
/// The framework timestamps this occurrence after its login atomic executor returns successfully.
/// An enclosing transaction may still be pending. HTTP credential delivery and client-side authentication
/// state are separate operations. This event applies to modes with or without server sessions.
/// </remarks>
public sealed class UserLoggedInContext : IAuthEventContext
{
    /// <summary>Creates an observation of successful server-side authentication issuance.</summary>
    public UserLoggedInContext(AuthEventMetadata metadata, TenantKey tenant, UserKey subjectUserKey, UAuthMode effectiveMode)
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

    /// <summary>Gets the resolved tenant of the authentication operation.</summary>
    public TenantKey Tenant { get; }

    /// <summary>Gets the user for whom the server issued authentication credentials.</summary>
    public UserKey SubjectUserKey { get; }

    /// <summary>Gets the effective authentication mode used for issuance.</summary>
    public UAuthMode EffectiveMode { get; }
}
