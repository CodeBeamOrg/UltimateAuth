using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Observes completion of device logout for a selected session chain.</summary>
/// <remarks>The command targets the sessions on that chain and can detach its active session. It may be a no-op and does not revoke the chain or disable the device. An enclosing transaction may still be pending.</remarks>
public sealed class DeviceSessionRevocationCompletedContext : IAuthEventContext
{
    /// <summary>Creates an observation for the resolved tenant and verified resource owner.</summary>
    public DeviceSessionRevocationCompletedContext(AuthEventMetadata metadata, TenantKey tenant, UserKey subjectUserKey)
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
