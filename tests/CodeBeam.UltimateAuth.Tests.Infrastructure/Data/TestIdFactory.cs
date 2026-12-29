using System.Security.Cryptography;
using System.Text;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Tests.Infrastructure.Data;

public sealed class TestIdFactory(Guid identityNamespace)
{
    public TenantKey DefaultTenant => TenantKeys.Single;
    public UserKey DefaultUser => User("default");
    public DeviceId DefaultDevice => Device("default");

    public TenantKey Tenant(string name) => TenantKey.FromExternal(Named("tenant", name).ToString("N"));
    public UserKey User(string name) => UserKey.FromGuid(Named("user", name));
    public DeviceId Device(string name) => DeviceId.Create(Named("device", name).ToString("N"));
    public AuthSessionId Session(string name) => AuthSessionId.Parse(Named("session", name).ToString("N"));
    public SessionChainId Chain(string name) => SessionChainId.From(Named("chain", name));
    public SessionRootId Root(string name) => SessionRootId.From(Named("root", name));

    public TenantKey NewTenant() => TenantKey.FromExternal(Guid.NewGuid().ToString("N"));
    public UserKey NewUser() => UserKey.New();
    public DeviceId NewDevice() => DeviceId.Create(Guid.NewGuid().ToString("N"));
    public AuthSessionId NewSession() => AuthSessionId.Parse(Guid.NewGuid().ToString("N"));
    public SessionChainId NewChain() => SessionChainId.New();
    public SessionRootId NewRoot() => SessionRootId.New();

    private Guid Named(string kind, string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        // Fixed namespace and type boundaries leave the full ordinal name in the input.
        var input = new UTF8Encoding(false, true).GetBytes($"{identityNamespace:N}/{kind}/{name}");
        return new Guid(SHA256.HashData(input).AsSpan(0, 16));
    }
}
