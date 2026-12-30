using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Server.Events;
using Microsoft.Extensions.DependencyInjection;

namespace CodeBeam.UltimateAuth.Server.Extensions;

/// <summary>Registers server-side authentication event observers.</summary>
public static class UAuthEventServiceCollectionExtensions
{
    /// <summary>Registers a scoped observer for the exact concrete event type.</summary>
    /// <remarks>Registering the same event and implementation pair again has no effect.</remarks>
    public static IServiceCollection AddUAuthEventHandler<TEvent, THandler>(this IServiceCollection services)
        where TEvent : IAuthEventContext
        where THandler : class, IUAuthEventHandler<TEvent>
    {
        UAuthEvents.RequireConcreteEventType(typeof(TEvent));
        return Register(services, typeof(TEvent), typeof(THandler),
            static (handler, context, ct) => ((IUAuthEventHandler<TEvent>)handler).HandleAsync((TEvent)context, ct));
    }

    /// <summary>Registers a scoped observer for all server events.</summary>
    /// <remarks>Catch-all and typed registrations are independent subscriptions.</remarks>
    public static IServiceCollection AddUAuthEventHandler<THandler>(this IServiceCollection services)
        where THandler : class, IUAuthEventHandler
        => Register(services, null, typeof(THandler),
            static (handler, context, ct) => ((IUAuthEventHandler)handler).HandleAsync(context, ct));

    private static IServiceCollection Register(IServiceCollection services, Type? eventType, Type implementationType,
        Func<object, IAuthEventContext, CancellationToken, Task> invoke)
    {
        ArgumentNullException.ThrowIfNull(services);
        if (implementationType.IsAbstract)
            throw new ArgumentException("An event handler implementation must be concrete.", nameof(implementationType));

        foreach (var service in services)
        {
            if (service.ServiceType == typeof(UAuthHandlerSubscription) && !service.IsKeyedService &&
                service.ImplementationInstance is UAuthHandlerSubscription existing &&
                existing.EventType == eventType && existing.ImplementationType == implementationType)
                return services;
        }

        var key = new object();
        services.AddKeyedScoped(implementationType, key, implementationType);
        services.AddSingleton(new UAuthHandlerSubscription(eventType, implementationType, key, invoke));
        return services;
    }
}
