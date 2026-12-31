using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Observes explicit revocation of an individual session record.</summary>
/// <remarks>Reports the first version-checked write of the session's revocation marker, including for an expired session. It does not describe a chain or token revocation. An enclosing transaction may still be pending.</remarks>
public sealed class SessionRevokedContext : IAuthEventContext
{
    /// <summary>Creates an observation for the resolved tenant and verified resource owner.</summary>
    public SessionRevokedContext(AuthEventMetadata metadata, TenantKey tenant, UserKey subjectUserKey)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        if (!tenant.IsNormal && !tenant.IsSingle)
            throw new ArgumentException("The observation requires a resolved resource tenant.", nameof(tenant));

        Metadata = metadata;
        Tenant = tenant;
        SubjectUserKey = subjectUserKey;
    }

    /// <inheritdoc />
    public AuthEventMetadata Metadata { get; }

    /// <summary>Gets the tenant that owns the affected authentication state.</summary>
    public TenantKey Tenant { get; }

    /// <summary>Gets the verified owner of the targeted authentication state.</summary>
    public UserKey SubjectUserKey { get; }
}
