using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Observes completion of an explicit single-chain revocation command.</summary>
/// <remarks>The cascade may have no effect when the chain and its sessions are already revoked. This event does not establish a new transition. An enclosing transaction may still be pending.</remarks>
public sealed class SessionChainRevocationCompletedContext : IAuthEventContext
{
    /// <summary>Creates an observation for the resolved tenant and verified resource owner.</summary>
    public SessionChainRevocationCompletedContext(AuthEventMetadata metadata, TenantKey tenant, UserKey subjectUserKey)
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
