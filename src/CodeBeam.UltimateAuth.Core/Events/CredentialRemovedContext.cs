using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Observes explicit soft deletion of an existing credential.</summary>
/// <remarks>The reference management service currently supports soft deletion of a password credential. Repeating the deletion of an already deleted credential does not publish. An enclosing transaction may still be pending.</remarks>
public sealed class CredentialRemovedContext : IAuthEventContext
{
    /// <summary>Creates an observation for a resolved tenant and verified credential owner.</summary>
    public CredentialRemovedContext(AuthEventMetadata metadata, TenantKey tenant, UserKey subjectUserKey, CredentialType credentialType)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        if (!tenant.IsNormal && !tenant.IsSingle)
            throw new ArgumentException("The observation requires a resolved resource tenant.", nameof(tenant));

        Metadata = metadata;
        Tenant = tenant;
        SubjectUserKey = subjectUserKey;
        CredentialType = credentialType;
    }

    /// <inheritdoc />
    public AuthEventMetadata Metadata { get; }

    /// <summary>Gets the tenant that owns the credential.</summary>
    public TenantKey Tenant { get; }

    /// <summary>Gets the verified credential owner.</summary>
    public UserKey SubjectUserKey { get; }

    /// <summary>Gets the type of credential affected by the operation.</summary>
    public CredentialType CredentialType { get; }
}
