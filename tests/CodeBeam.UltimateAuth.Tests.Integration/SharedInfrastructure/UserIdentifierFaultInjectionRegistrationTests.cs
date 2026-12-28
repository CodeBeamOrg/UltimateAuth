using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Tests.Infrastructure.DependencyInjection;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Persistence.UserIdentifiers;
using CodeBeam.UltimateAuth.Users.Reference;
using Microsoft.Extensions.DependencyInjection;

namespace CodeBeam.UltimateAuth.Tests.Integration.SharedInfrastructure;

public sealed class UserIdentifierFaultInjectionRegistrationTests
{
    [Theory]
    [InlineData(ServiceLifetime.Scoped, false)]
    [InlineData(ServiceLifetime.Scoped, true)]
    [InlineData(ServiceLifetime.Singleton, false)]
    [InlineData(ServiceLifetime.Singleton, true)]
    public async Task ContainerOwnsInnerFactoryAndDependencies(ServiceLifetime lifetime, bool useFactory)
    {
        var events = new List<string>();
        IServiceCollection services = new ServiceCollection();
        services.AddSingleton(events);
        services.Add(ServiceDescriptor.Describe(typeof(FactoryDependency), typeof(FactoryDependency), lifetime));
        services.Add(useFactory
            ? ServiceDescriptor.Describe(typeof(IUserIdentifierStoreFactory),
                sp => new OwnedFactory(sp.GetRequiredService<FactoryDependency>()), lifetime)
            : ServiceDescriptor.Describe(typeof(IUserIdentifierStoreFactory), typeof(OwnedFactory), lifetime));

        services.AddUserIdentifierFaultInjection(new UserIdentifierStoreFaultState());

        var provider = services.BuildServiceProvider(new ServiceProviderOptions
        {
            ValidateScopes = true,
            ValidateOnBuild = true
        });

        var singleton = lifetime == ServiceLifetime.Singleton;
        await using (provider)
        {
            if (!singleton)
                Assert.Throws<InvalidOperationException>(() => provider.GetRequiredService<IUserIdentifierStoreFactory>());

            await using (var first = provider.CreateAsyncScope())
            {
                var decorated = first.ServiceProvider.GetRequiredService<IUserIdentifierStoreFactory>();
                Assert.Same(decorated, first.ServiceProvider.GetRequiredService<IUserIdentifierStoreFactory>());

                await using (var second = provider.CreateAsyncScope())
                {
                    var other = second.ServiceProvider.GetRequiredService<IUserIdentifierStoreFactory>();
                    if (singleton)
                        Assert.Same(decorated, other);
                    else
                        Assert.NotSame(decorated, other);

                    Assert.Empty(events);
                }

                Assert.Equal(singleton ? 0 : 2, events.Count);
            }

            Assert.Equal(singleton ? 0 : 4, events.Count);
        }

        Assert.Equal(singleton
            ? new[] { "factory", "dependency" }
            : new[] { "factory", "dependency", "factory", "dependency" }, events);
    }

    [Fact]
    public async Task ImplementationInstanceRemainsCallerOwned()
    {
        using var original = new CallerOwnedFactory();
        IServiceCollection services = new ServiceCollection();
        services.AddSingleton<IUserIdentifierStoreFactory>(original);
        services.AddUserIdentifierFaultInjection(new UserIdentifierStoreFaultState());

        await using (var provider = services.BuildServiceProvider())
        {
            var decorated = provider.GetRequiredService<IUserIdentifierStoreFactory>();
            Assert.NotSame(original, decorated);
            Assert.Same(decorated, provider.GetRequiredService<IUserIdentifierStoreFactory>());
        }

        Assert.False(original.Disposed);
    }

    private sealed class OwnedFactory(FactoryDependency dependency) : IUserIdentifierStoreFactory, IAsyncDisposable
    {
        public IUserIdentifierStore Create(TenantKey tenant) => throw new NotSupportedException();

        public ValueTask DisposeAsync()
        {
            dependency.Events.Add("factory");
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FactoryDependency(List<string> events) : IDisposable
    {
        public List<string> Events => events;

        public void Dispose() => Events.Add("dependency");
    }

    private sealed class CallerOwnedFactory : IUserIdentifierStoreFactory, IDisposable
    {
        public bool Disposed { get; private set; }

        public IUserIdentifierStore Create(TenantKey tenant) => throw new NotSupportedException();

        public void Dispose() => Disposed = true;
    }
}
