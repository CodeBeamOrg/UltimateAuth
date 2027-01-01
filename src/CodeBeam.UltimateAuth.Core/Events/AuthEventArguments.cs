using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Events;

internal static class AuthEventArguments
{
    public static bool IsResourceTenant(TenantKey tenant) => tenant.IsNormal || tenant.IsSingle;

    public static bool IsSubject(UserKey subject) => !string.IsNullOrWhiteSpace(subject.Value);

    public static bool IsScope(AuthenticationSecurityScope scope, CredentialType? credentialType)
        => scope switch
        {
            AuthenticationSecurityScope.Account => credentialType is null,
            AuthenticationSecurityScope.Factor => credentialType is CredentialType type && Enum.IsDefined(type),
            _ => false
        };

    public static void Validate(AuthEventMetadata metadata, TenantKey tenant, UserKey? subjectUserKey)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        if (!IsResourceTenant(tenant))
            throw new ArgumentException("The observation requires a resolved resource tenant.", nameof(tenant));

        if (subjectUserKey is UserKey subject && !IsSubject(subject))
            throw new ArgumentException("The observation requires a valid subject when specified.", nameof(subjectUserKey));
    }

    public static void ValidateEnum<T>(T value, string parameterName) where T : struct, Enum
    {
        if (!Enum.IsDefined(value))
            throw new ArgumentOutOfRangeException(parameterName);
    }

    public static void ValidateScope(AuthenticationSecurityScope scope, CredentialType? credentialType)
    {
        ValidateEnum(scope, nameof(scope));

        if ((scope == AuthenticationSecurityScope.Factor) != credentialType.HasValue)
            throw new ArgumentException("A credential type is required only for factor scope.", nameof(credentialType));

        if (credentialType is CredentialType type)
            ValidateEnum(type, nameof(credentialType));
    }
}
