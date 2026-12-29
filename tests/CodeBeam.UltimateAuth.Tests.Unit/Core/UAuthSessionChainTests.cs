using CodeBeam.UltimateAuth.Tests.Infrastructure.Data;
﻿using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public sealed class UAuthSessionChainTests
{
    [Fact]
    public void New_chain_has_expected_initial_state()
    {
        var data = new TestData();
        var now = data.Clock.UtcNow;
        var root = data.Lineages.CreateRoot(data.Users.Create(userKey: UserKey.FromString("user-1")));
        var chain = data.Lineages.CreateChain(root, TestDevice.Default());

        Assert.Equal(0, chain.RotationCount);
        Assert.Null(chain.ActiveSessionId);
        Assert.False(chain.IsRevoked);
    }

    [Fact]
    public void Rotating_chain_sets_active_session_and_increments_rotation()
    {
        var data = new TestData();
        var now = data.Clock.UtcNow;
        var root = data.Lineages.CreateRoot(data.Users.Create(userKey: UserKey.FromString("user-1")));
        var chain = data.Lineages.CreateChain(root, TestDevice.Default());

        var sessionId = data.Ids.Session("s1");
        var rotated = chain.RotateSession(sessionId, now);

        Assert.Equal(1, rotated.RotationCount);
        Assert.Equal(sessionId, rotated.ActiveSessionId);
        Assert.NotSame(chain, rotated);
    }

    [Fact]
    public void Multiple_rotations_increment_rotation_count()
    {
        var data = new TestData();
        var now = data.Clock.UtcNow;
        var root = data.Lineages.CreateRoot(data.Users.Create(userKey: UserKey.FromString("user-1")));
        var chain = data.Lineages.CreateChain(root, TestDevice.Default());

        var first = chain.RotateSession(data.Ids.Session("s1"), now);
        var second = first.RotateSession(data.Ids.Session("s2"), now);

        Assert.Equal(2, second.RotationCount);
        Assert.Equal(data.Ids.Session("s2"), second.ActiveSessionId);
    }

    [Fact]
    public void Revoked_chain_does_not_rotate()
    {
        var data = new TestData();
        var now = data.Clock.UtcNow;
        var root = data.Lineages.CreateRoot(data.Users.Create(userKey: UserKey.FromString("user-1")));
        var chain = data.Lineages.CreateChain(root, TestDevice.Default());

        var revoked = chain.Revoke(now);
        var rotated = revoked.RotateSession(data.Ids.Session("s2"), now);

        Assert.Same(revoked, rotated);
        Assert.True(rotated.IsRevoked);
    }

    [Fact]
    public void Revoking_chain_sets_revocation_fields()
    {
        var data = new TestData();
        var now = data.Clock.UtcNow;
        var root = data.Lineages.CreateRoot(data.Users.Create(userKey: UserKey.FromString("user-1")));
        var chain = data.Lineages.CreateChain(root, TestDevice.Default());

        var revoked = chain.Revoke(now);

        Assert.True(revoked.IsRevoked);
        Assert.Equal(now, revoked.RevokedAt);
    }

    [Fact]
    public void Revoking_already_revoked_chain_is_idempotent()
    {
        var data = new TestData();
        var now = data.Clock.UtcNow;
        var root = data.Lineages.CreateRoot(data.Users.Create(userKey: UserKey.FromString("user-1")));
        var chain = data.Lineages.CreateChain(root, TestDevice.Default());

        var revoked1 = chain.Revoke(now);
        var revoked2 = revoked1.Revoke(now.AddMinutes(1));

        Assert.Same(revoked1, revoked2);
    }

    [Theory]
    [InlineData(null, 60, SessionState.Active)]
    [InlineData(0, 60, SessionState.Active)]
    [InlineData(10, 9, SessionState.Active)]
    [InlineData(10, 10, SessionState.Expired)]
    [InlineData(10, 11, SessionState.Expired)]
    public void GetState_ShouldRespectIdleTimeout(int? idleSeconds, int elapsedSeconds, SessionState expectedState)
    {
        var data = new TestData();
        var now = data.Clock.UtcNow;
        var root = data.Lineages.CreateRoot(data.Users.Create(userKey: UserKey.FromString("user-1")));
        var chain = data.Lineages.CreateChain(root, TestDevice.Default());

        var idleTimeout = idleSeconds.HasValue
            ? TimeSpan.FromSeconds(idleSeconds.Value)
            : (TimeSpan?)null;

        var state = chain.GetState(now.AddSeconds(elapsedSeconds), idleTimeout);

        Assert.Equal(expectedState, state);
    }
}
