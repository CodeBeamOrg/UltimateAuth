using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Observes refresh-token reuse classified by the existing server policy.</summary>
/// <remarks>
/// The timestamp is recorded after the relevant store execution returns. The observation does not
/// establish theft, presenter identity, a new mutation, or immediate invalidation of access tokens.
/// </remarks>
public sealed class RefreshTokenReuseDetectedContext : IAuthEventContext
{
    /// <summary>Creates an observation with a resolved tenant and the reported mitigation disposition.</summary>
    public RefreshTokenReuseDetectedContext(AuthEventMetadata metadata, TenantKey tenant,
        UserKey? subjectUserKey, UAuthMode effectiveMode, RefreshTokenReplayMitigation mitigation)
    {
        AuthEventArguments.Validate(metadata, tenant, subjectUserKey);
        AuthEventArguments.ValidateEnum(mitigation, nameof(mitigation));
        AuthEventArguments.ValidateEnum(effectiveMode, nameof(effectiveMode));

        Metadata = metadata;
        Tenant = tenant;
        SubjectUserKey = subjectUserKey;
        EffectiveMode = effectiveMode;
        Mitigation = mitigation;
    }

    /// <inheritdoc />
    public AuthEventMetadata Metadata { get; }

    /// <summary>Gets the resolved tenant associated with the observed credential.</summary>
    public TenantKey Tenant { get; }

    /// <summary>Gets the stored credential owner, when known.</summary>
    public UserKey? SubjectUserKey { get; }

    /// <summary>Gets the effective authentication mode in which reuse was classified.</summary>
    public UAuthMode EffectiveMode { get; }

    /// <summary>Gets the reported refresh-credential mitigation disposition.</summary>
    public RefreshTokenReplayMitigation Mitigation { get; }
}
