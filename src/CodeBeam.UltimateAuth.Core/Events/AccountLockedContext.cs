using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Observes a newly established authentication lock for a user.</summary>
/// <remarks>Lockout is scoped to the account or a credential factor. An enclosing transaction may still be pending.</remarks>
public sealed class AccountLockedContext : IAuthEventContext
{
    /// <summary>Creates an observation of an authentication lockout transition.</summary>
    public AccountLockedContext(AuthEventMetadata metadata, TenantKey tenant, UserKey subjectUserKey,
        AuthenticationSecurityScope scope, CredentialType? credentialType, DateTimeOffset lockedUntil)
    {
        AuthEventArguments.Validate(metadata, tenant, subjectUserKey);
        AuthEventArguments.ValidateScope(scope, credentialType);
        Metadata = metadata;
        Tenant = tenant;
        SubjectUserKey = subjectUserKey;
        Scope = scope;
        CredentialType = credentialType;
        LockedUntil = lockedUntil.ToUniversalTime();
    }

    /// <inheritdoc />
    public AuthEventMetadata Metadata { get; }
    /// <summary>Gets the tenant that owns the authentication state.</summary>
    public TenantKey Tenant { get; }
    /// <summary>Gets the affected user.</summary>
    public UserKey SubjectUserKey { get; }
    /// <summary>Gets the scope of the newly established lock.</summary>
    public AuthenticationSecurityScope Scope { get; }
    /// <summary>Gets the credential type for a factor-scoped lock.</summary>
    public CredentialType? CredentialType { get; }
    /// <summary>Gets the UTC expiration of the lock established by the update.</summary>
    public DateTimeOffset LockedUntil { get; }
}
