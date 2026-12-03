using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Sessions.EntityFrameworkCore;

internal static class SessionProjectionMapper
{
    public static UAuthSession ToDomain(this SessionProjection p)
    {
        return UAuthSession.FromProjection(
            p.SessionId,
            p.Tenant,
            p.UserKey,
            p.ChainId,
            p.CreatedAt,
            p.ExpiresAt,
            p.RevokedAt,
            p.SecurityVersionAtCreation,
            p.Device,
            p.Claims,
            p.Metadata,
            p.Version,
            p.CredentialPurpose
        );
    }

    public static SessionProjection ToProjection(this UAuthSession s)
    {
        return new SessionProjection
        {
            SessionId = s.SessionId,
            Tenant = s.Tenant,
            UserKey = s.UserKey,
            ChainId = s.ChainId,

            CreatedAt = s.CreatedAt,
            ExpiresAt = s.ExpiresAt,
            RevokedAt = s.RevokedAt,

            SecurityVersionAtCreation = s.SecurityVersionAtCreation,
            Device = s.Device,
            Claims = s.Claims,
            Metadata = s.Metadata,
            Version = s.Version,
            CredentialPurpose = s.CredentialPurpose,
        };
    }

    public static void UpdateProjection(this UAuthSession source, SessionProjection target)
    {
        target.ExpiresAt = source.ExpiresAt;
        target.RevokedAt = source.RevokedAt;
        target.SecurityVersionAtCreation = source.SecurityVersionAtCreation;
        target.Device = source.Device;
        target.Claims = source.Claims;
        target.Metadata = source.Metadata;

        if (target.CredentialPurpose != source.CredentialPurpose)
            throw new InvalidOperationException("Session credential purpose cannot be changed.");

        // Version store-owned
    }
}
