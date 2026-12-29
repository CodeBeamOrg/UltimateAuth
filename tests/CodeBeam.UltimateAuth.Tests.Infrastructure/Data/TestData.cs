using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Time;

namespace CodeBeam.UltimateAuth.Tests.Infrastructure.Data;

public sealed class TestData
{
    public TestData(IClock? clock = null, Guid? identityNamespace = null)
    {
        Clock = clock ?? new ManualClock();
        Ids = new TestIdFactory(identityNamespace ?? Guid.NewGuid());
        Tenants = new TestTenantFactory(Ids);
        Users = new TestUserFactory(Ids);
        Devices = new TestDeviceFactory(Ids);
        Sessions = new TestSessionFactory(Ids, Users, Devices, Clock);
        Lineages = new TestLineageFactory(Ids, Users, Devices, Sessions, Clock);
    }

    public IClock Clock { get; }
    public TestIdFactory Ids { get; }
    public TestTenantFactory Tenants { get; }
    public TestUserFactory Users { get; }
    public TestDeviceFactory Devices { get; }
    public TestSessionFactory Sessions { get; }
    public TestLineageFactory Lineages { get; }
}
