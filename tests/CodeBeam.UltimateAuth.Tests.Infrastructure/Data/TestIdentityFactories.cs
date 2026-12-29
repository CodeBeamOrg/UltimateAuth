using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Tests.Infrastructure.Data;

public readonly record struct TestUserIdentity(TenantKey Tenant, UserKey UserKey);

public sealed class TestTenantFactory(TestIdFactory ids)
{
    public TenantKey Create(string? name = null) => name is null ? ids.NewTenant() : ids.Tenant(name);
}

public sealed class TestUserFactory(TestIdFactory ids)
{
    public TestUserIdentity Create(TenantKey? tenant = null, UserKey? userKey = null)
        => new(tenant ?? ids.DefaultTenant, userKey ?? ids.NewUser());

    public TestUserIdentity Named(string name, TenantKey? tenant = null)
        => Create(tenant, ids.User(name));
}

public sealed class TestDeviceFactory(TestIdFactory ids)
{
    public DeviceContext Create(DeviceId? id = null, string? deviceType = null, string? platform = null,
        string? operatingSystem = null, string? browser = null, string? ipAddress = null)
        => DeviceContext.Create(id ?? ids.NewDevice(), deviceType, platform, operatingSystem, browser, ipAddress);

    public DeviceContext Named(string name) => Create(ids.Device(name));
}
