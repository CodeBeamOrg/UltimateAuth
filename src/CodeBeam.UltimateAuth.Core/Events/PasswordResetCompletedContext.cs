using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Observes completion of a proof-based password reset.</summary>
/// <remarks>The workflow accepted and consumed the reset proof and completed its configured authentication invalidation. An enclosing transaction may still be pending.</remarks>
public sealed class PasswordResetCompletedContext : IAuthEventContext
{
    /// <summary>Creates an observation for a resolved tenant and verified credential owner.</summary>
    public PasswordResetCompletedContext(AuthEventMetadata metadata, TenantKey tenant, UserKey subjectUserKey)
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

    /// <summary>Gets the tenant that owns the credential.</summary>
    public TenantKey Tenant { get; }

    /// <summary>Gets the verified credential owner.</summary>
    public UserKey SubjectUserKey { get; }
}
