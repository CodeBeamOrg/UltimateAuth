using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Data;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Time;

namespace CodeBeam.UltimateAuth.Tests.Unit.Helpers;

public sealed class TestDataTests
{
    [Fact]
    public void NamedIdentitiesAreStableAndCanBeReproduced()
    {
        var scope = Guid.NewGuid();
        var first = new TestData(identityNamespace: scope).Ids;
        var second = new TestData(identityNamespace: scope).Ids;
        var name = new string('a', 300);
        Assert.True(first.DefaultTenant.IsSingle);
        Assert.Equal(first.DefaultUser, second.DefaultUser);
        Assert.Equal(first.DefaultDevice, second.DefaultDevice);
        Assert.Equal(first.User(name), second.User(name));
        Assert.Equal(first.Tenant(name), second.Tenant(name));
        Assert.Equal(first.Device(name), second.Device(name));
        Assert.Equal(first.Session(name), second.Session(name));
        Assert.Equal(first.Chain(name), second.Chain(name));
        Assert.Equal(first.Root(name), second.Root(name));
        Assert.NotEqual(first.User(name), first.User(name + "x"));
        Assert.NotEqual(first.Session(name).Value, first.User(name).Value);
        Assert.NotEqual(first.Root(name).Value, first.Chain(name).Value);
        Assert.NotEqual(first.NewUser(), second.NewUser());
        Assert.NotEqual(first.NewSession(), second.NewSession());
        Assert.NotEqual(first.NewDevice(), second.NewDevice());
        Assert.NotEqual(new TestData().Ids.User(name), new TestData().Ids.User(name));
    }

    [Fact]
    public void LineageUsesOneIdentityDeviceAndTimestamp()
    {
        var clock = new ManualClock();
        var data = new TestData(clock);
        var user = data.Users.Named("alice", data.Tenants.Create("team"));
        var device = data.Devices.Named("phone");
        var now = clock.UtcNow;
        var lineage = data.Lineages.Create(user, device);
        Assert.Equal(user.Tenant, lineage.Root.Tenant);
        Assert.Equal(user.Tenant, lineage.Chain.Tenant);
        Assert.Equal(user.Tenant, lineage.Session.Tenant);
        Assert.Equal(user.UserKey, lineage.Root.UserKey);
        Assert.Equal(user.UserKey, lineage.Chain.UserKey);
        Assert.Equal(user.UserKey, lineage.Session.UserKey);
        Assert.Equal(lineage.Root.RootId, lineage.Chain.RootId);
        Assert.Equal(lineage.Chain.ChainId, lineage.Session.ChainId);
        Assert.Equal(lineage.Session.SessionId, lineage.Chain.ActiveSessionId);
        Assert.Equal(device, lineage.Session.Device);
        Assert.Equal(now, lineage.Root.CreatedAt);
        Assert.Equal(now, lineage.Chain.CreatedAt);
        Assert.Equal(now, lineage.Session.CreatedAt);

        clock.Advance(TimeSpan.FromMinutes(1));
        var successor = data.Sessions.CreateForChain(lineage.Chain);
        Assert.Equal(clock.UtcNow, successor.CreatedAt);
        Assert.Equal(lineage.Session.SessionId, lineage.Chain.ActiveSessionId);
        Assert.Equal(now, lineage.Session.CreatedAt);
        Assert.NotEqual(lineage.Session.SessionId, successor.SessionId);
        Assert.NotEqual(clock.UtcNow, new TestData().Clock.UtcNow);
    }

    [Fact]
    public void ExplicitExpiryAndIndependentRootsArePreserved()
    {
        var data = new TestData();
        var user = data.Users.Create();
        var now = data.Clock.UtcNow;
        var expired = data.Sessions.Create(user, expiresAt: now.AddTicks(-1));
        Assert.True(expired.ExpiresAt < now);
        Assert.Throws<ArgumentOutOfRangeException>(() => data.Lineages.Create(user, expiresAt: now));
        var lineage = data.Lineages.Create(user, expiresAt: now.AddHours(1));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            data.Sessions.CreateForChain(lineage.Chain, createdAt: now.AddTicks(-1)));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            data.Sessions.CreateForChain(lineage.Chain, expiresAt: now.AddHours(2)));

        var first = data.Lineages.CreateRoot(user);
        var second = data.Lineages.CreateRoot(user);
        first.Version = 1;
        Assert.Equal(0, second.Version);
        Assert.NotEqual(first.RootId, second.RootId);
    }

    [Fact]
    public async Task ConcurrentGenerationUsesStableNamesAndDistinctFreshIds()
    {
        var data = new TestData();
        var ct = TestContext.Current.CancellationToken;
        var tasks = Enumerable.Range(0, 16).Select(_ => Task.Run(() =>
            (Named: data.Ids.Session("stable"), Fresh: data.Ids.NewSession(),
                Independent: new TestData().Ids.Session("stable")), ct)).ToArray();

        var results = await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(5), ct);
        Assert.Single(results.Select(x => x.Named).Distinct());
        Assert.Equal(16, results.Select(x => x.Fresh).Distinct().Count());
        Assert.Equal(16, results.Select(x => x.Independent).Distinct().Count());
    }
}
