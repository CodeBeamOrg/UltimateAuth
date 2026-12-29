using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Tests.Infrastructure.Data;

public sealed class TestSessionFactory(TestIdFactory ids, TestUserFactory users, TestDeviceFactory devices, IClock clock)
{
    public UAuthSession Create(TestUserIdentity? user = null, DeviceContext? device = null,
        AuthSessionId? sessionId = null, SessionChainId? chainId = null, DateTimeOffset? createdAt = null,
        DateTimeOffset? expiresAt = null, long securityVersion = 0, ClaimsSnapshot? claims = null,
        SessionMetadata? metadata = null, SessionIdPurpose credentialPurpose = SessionIdPurpose.Opaque)
    {
        var identity = user ?? users.Create();
        var now = createdAt ?? clock.UtcNow;
        return UAuthSession.Create(sessionId ?? ids.NewSession(), identity.Tenant, identity.UserKey,
            chainId ?? ids.NewChain(), now, expiresAt ?? now.AddHours(1), securityVersion,
            device ?? devices.Create(), claims ?? ClaimsSnapshot.Empty, metadata ?? new SessionMetadata(), credentialPurpose);
    }

    public UAuthSession CreateForChain(UAuthSessionChain chain, AuthSessionId? sessionId = null,
        DateTimeOffset? createdAt = null, DateTimeOffset? expiresAt = null)
    {
        var now = createdAt ?? clock.UtcNow;
        var expiration = expiresAt ?? chain.AbsoluteExpiresAt ?? now.AddHours(1);
        if (now < chain.CreatedAt)
            throw new ArgumentOutOfRangeException(nameof(createdAt), "The session cannot precede its chain.");
        if (expiration > chain.AbsoluteExpiresAt)
            throw new ArgumentOutOfRangeException(nameof(expiresAt), "The session cannot outlive its chain.");

        return Create(new TestUserIdentity(chain.Tenant, chain.UserKey), chain.Device, sessionId, chain.ChainId,
            now, expiration, chain.SecurityVersionAtCreation, chain.ClaimsSnapshot);
    }
}
