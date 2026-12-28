using CodeBeam.UltimateAuth.Tests.Infrastructure.Persistence.UserIdentifiers;
using CodeBeam.UltimateAuth.Users.Reference;
using Microsoft.Extensions.DependencyInjection;

namespace CodeBeam.UltimateAuth.Tests.Infrastructure.DependencyInjection;

public static class UserIdentifierFaultInjectionExtensions
{
    public static void AddUserIdentifierFaultInjection(
        this IServiceCollection services, UserIdentifierStoreFaultState fault)
    {
        var serviceType = typeof(IUserIdentifierStoreFactory);
        var original = services.LastOrDefault(d => d.ServiceType == serviceType && !d.IsKeyedService)
            ?? throw new InvalidOperationException("An unkeyed identifier store factory must be registered first.");

        // Keep the inner registration owned by DI. Instance registrations remain caller-owned.
        var key = new object();
        var inner = original.ImplementationType is { } type
            ? ServiceDescriptor.DescribeKeyed(serviceType, key, type, original.Lifetime)
            : original.ImplementationFactory is { } factory
                ? ServiceDescriptor.DescribeKeyed(serviceType, key, (sp, _) => factory(sp), original.Lifetime)
                : ServiceDescriptor.KeyedSingleton(serviceType, key, original.ImplementationInstance!);

        services[services.IndexOf(original)] = ServiceDescriptor.Describe(
            serviceType,
            sp => new FailingUserIdentifierStoreFactory(sp.GetRequiredKeyedService<IUserIdentifierStoreFactory>(key), fault),
            original.Lifetime);
        services.Add(inner);
    }
}
