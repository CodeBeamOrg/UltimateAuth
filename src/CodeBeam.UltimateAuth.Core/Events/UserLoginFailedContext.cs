using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Observes a completed rejection in final server-side credential authentication.</summary>
/// <remarks>Preview, continuation, and failed issuance do not publish this event.</remarks>
public sealed class UserLoginFailedContext : IAuthEventContext
{
    /// <summary>Creates an observation of a rejected credential authentication attempt.</summary>
    public UserLoginFailedContext(AuthEventMetadata metadata, TenantKey tenant, UserKey? subjectUserKey, UAuthMode effectiveMode)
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
    /// <summary>Gets the resolved tenant of the attempted authentication.</summary>
    public TenantKey Tenant { get; }
    /// <summary>Gets the resolved account, when known. This does not identify the presenter.</summary>
    public UserKey? SubjectUserKey { get; }
    /// <summary>Gets the effective authentication mode of the operation.</summary>
    public UAuthMode EffectiveMode { get; }
}
