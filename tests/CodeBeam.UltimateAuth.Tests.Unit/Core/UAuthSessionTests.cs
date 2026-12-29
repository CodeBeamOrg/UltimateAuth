using CodeBeam.UltimateAuth.Tests.Infrastructure.Data;
﻿using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class UAuthSessionTests
{
    private const string ValidRaw = "session-aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string ValidDeviceId = "deviceidshouldbelongandstrongenough!?1234567890";

    [Fact]
    public void Revoke_marks_session_as_revoked()
    {
        var data = new TestData();
        var now = data.Clock.UtcNow;

        var session = data.Sessions.Create(
            user: data.Users.Create(userKey: UserKey.FromString("user-1")),
            device: data.Devices.Create(DeviceId.Create(ValidDeviceId)),
            sessionId: AuthSessionId.Parse(ValidRaw),
            expiresAt: now.AddMinutes(10));

        var revoked = session.Revoke(now);

        Assert.False(session.IsRevoked);
        Assert.True(revoked.IsRevoked);
        Assert.Equal(now, revoked.RevokedAt);
    }

    [Fact]
    public void Revoking_twice_returns_same_instance()
    {
        var data = new TestData();
        var now = data.Clock.UtcNow;

        var session = data.Sessions.Create(
            user: data.Users.Create(userKey: UserKey.FromString("user-1")),
            device: data.Devices.Create(DeviceId.Create(ValidDeviceId)),
            sessionId: AuthSessionId.Parse(ValidRaw),
            expiresAt: now.AddMinutes(10));

        var revoked1 = session.Revoke(now);
        var revoked2 = revoked1.Revoke(now.AddMinutes(1));

        Assert.Same(revoked1, revoked2);
    }
}
