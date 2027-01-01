using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Observes completed account creation after configured provisioning integrations.</summary>
/// <remarks>An enclosing transaction may still be pending. The tenant and subject keys remain sensitive.</remarks>
public sealed class AccountCreatedContext : IAuthEventContext
{
    /// <summary>Creates an observation for a resolved tenant and affected account.</summary>
    public AccountCreatedContext(AuthEventMetadata metadata, TenantKey tenant, UserKey subjectUserKey)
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

    /// <summary>Gets the resolved tenant that owns the account.</summary>
    public TenantKey Tenant { get; }

    /// <summary>Gets the affected account's user key.</summary>
    public UserKey SubjectUserKey { get; }
}
