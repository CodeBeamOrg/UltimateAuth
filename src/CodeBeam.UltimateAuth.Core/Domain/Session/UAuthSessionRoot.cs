using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Domain;

public sealed class UAuthSessionRoot : IVersionedEntity
{
    public SessionRootId RootId { get; }
    public TenantKey Tenant { get; }
    public UserKey UserKey { get; }

    public DateTimeOffset CreatedAt { get; }
    public DateTimeOffset? UpdatedAt { get; }
    public DateTimeOffset? RevokedAt { get; }

    public long OwnerSecurityVersion { get; }

    public long SecurityVersion { get; }

    public long Version { get; set; }

    public bool IsRevoked => RevokedAt != null;

    private UAuthSessionRoot(
        SessionRootId rootId,
        TenantKey tenant,
        UserKey userKey,
        DateTimeOffset createdAt,
        DateTimeOffset? updatedAt,
        DateTimeOffset? revokedAt,
        long ownerSecurityVersion,
        long securityVersion,
        long version)
    {
        RootId = rootId;
        Tenant = tenant;
        UserKey = userKey;
        CreatedAt = createdAt;
        UpdatedAt = updatedAt;
        RevokedAt = revokedAt;
        OwnerSecurityVersion = ownerSecurityVersion;
        SecurityVersion = securityVersion;
        Version = version;
    }

    public static UAuthSessionRoot Create(
        TenantKey tenant,
        UserKey userKey,
        DateTimeOffset at,
        long ownerSecurityVersion = 0)
    {
        if (ownerSecurityVersion < 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(ownerSecurityVersion));
        }

        return new UAuthSessionRoot(
            SessionRootId.New(),
            tenant,
            userKey,
            at,
            null,
            null,
            ownerSecurityVersion,
            0,
            0);
    }

    public UAuthSessionRoot IncreaseSecurityVersion(
        DateTimeOffset at)
    {
        return new UAuthSessionRoot(
            RootId,
            Tenant,
            UserKey,
            CreatedAt,
            at,
            RevokedAt,
            OwnerSecurityVersion,
            checked(SecurityVersion + 1),
            checked(Version + 1));
    }

    public UAuthSessionRoot Revoke(DateTimeOffset at)
    {
        if (IsRevoked)
            return this;

        return new UAuthSessionRoot(
            RootId,
            Tenant,
            UserKey,
            CreatedAt,
            at,
            at,
            OwnerSecurityVersion,
            checked(SecurityVersion + 1),
            checked(Version + 1));
    }

    internal static UAuthSessionRoot FromProjection(
        SessionRootId rootId,
        TenantKey tenant,
        UserKey userKey,
        DateTimeOffset createdAt,
        DateTimeOffset? updatedAt,
        DateTimeOffset? revokedAt,
        long securityVersion,
        long version,
        long ownerSecurityVersion = 0)
    {
        return new UAuthSessionRoot(
            rootId,
            tenant,
            userKey,
            createdAt,
            updatedAt,
            revokedAt,
            ownerSecurityVersion,
            securityVersion,
            version);
    }
}
