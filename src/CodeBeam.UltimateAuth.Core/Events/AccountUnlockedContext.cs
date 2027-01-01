using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Observes explicit removal of an active authentication lock.</summary>
/// <remarks>Automatic expiration and counter-only resets do not publish this event. An enclosing transaction may still be pending.</remarks>
public sealed class AccountUnlockedContext : IAuthEventContext
{
    /// <summary>Creates an observation of an explicit authentication unlock transition.</summary>
    public AccountUnlockedContext(AuthEventMetadata metadata, TenantKey tenant, UserKey subjectUserKey,
        AuthenticationSecurityScope scope, CredentialType? credentialType)
    {
        AuthEventArguments.Validate(metadata, tenant, subjectUserKey);
        AuthEventArguments.ValidateScope(scope, credentialType);
        Metadata = metadata;
        Tenant = tenant;
        SubjectUserKey = subjectUserKey;
        Scope = scope;
        CredentialType = credentialType;
    }

    /// <inheritdoc />
    public AuthEventMetadata Metadata { get; }
    /// <summary>Gets the tenant that owns the authentication state.</summary>
    public TenantKey Tenant { get; }
    /// <summary>Gets the affected user.</summary>
    public UserKey SubjectUserKey { get; }
    /// <summary>Gets the scope of the cleared lock.</summary>
    public AuthenticationSecurityScope Scope { get; }
    /// <summary>Gets the credential type for a factor-scoped unlock.</summary>
    public CredentialType? CredentialType { get; }
}
