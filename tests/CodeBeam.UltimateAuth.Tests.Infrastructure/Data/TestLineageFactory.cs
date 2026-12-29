using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Tests.Infrastructure.Data;

public sealed record TestSessionLineage(UAuthSessionRoot Root, UAuthSessionChain Chain, UAuthSession Session);

public sealed class TestLineageFactory(TestIdFactory ids, TestUserFactory users, TestDeviceFactory devices,
    TestSessionFactory sessions, IClock clock)
{
    public UAuthSessionRoot CreateRoot(TestUserIdentity user, DateTimeOffset? createdAt = null, long ownerSecurityVersion = 0)
        => UAuthSessionRoot.Create(user.Tenant, user.UserKey, createdAt ?? clock.UtcNow, ownerSecurityVersion);

    public UAuthSessionChain CreateChain(UAuthSessionRoot root, DeviceContext? device = null,
        SessionChainId? chainId = null, DateTimeOffset? createdAt = null, DateTimeOffset? expiresAt = null,
        long? securityVersion = null, ClaimsSnapshot? claims = null)
        => UAuthSessionChain.Create(chainId ?? ids.NewChain(), root.RootId, root.Tenant, root.UserKey,
            createdAt ?? clock.UtcNow, expiresAt, device ?? devices.Create(), claims ?? ClaimsSnapshot.Empty,
            securityVersion ?? root.SecurityVersion);

    public TestSessionLineage Create(TestUserIdentity? user = null, DeviceContext? device = null,
        DateTimeOffset? createdAt = null, DateTimeOffset? expiresAt = null)
    {
        var now = createdAt ?? clock.UtcNow;
        if (expiresAt <= now)
            throw new ArgumentOutOfRangeException(nameof(expiresAt), "An active lineage must expire after creation.");

        var root = CreateRoot(user ?? users.Create(), now);
        var chain = CreateChain(root, device, createdAt: now, expiresAt: expiresAt);
        var session = sessions.CreateForChain(chain, createdAt: now);
        return new(root, chain.AttachSession(session.SessionId, now), session);
    }
}
