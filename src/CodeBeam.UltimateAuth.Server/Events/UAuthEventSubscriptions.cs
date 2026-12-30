using System.Collections.Frozen;
using CodeBeam.UltimateAuth.Core.Events;

namespace CodeBeam.UltimateAuth.Server.Events;

internal sealed class UAuthEventSubscriptions
{
    private readonly Observer[] _any;
    private readonly FrozenDictionary<Type, Observer[]> _routes;

    public UAuthEventSubscriptions(UAuthEvents options, IEnumerable<UAuthHandlerSubscription> handlers)
    {
        var generic = options.GetSubscriptions().ToLookup(subscription => subscription.EventType);
        var typed = handlers.ToLookup(handler => handler.EventType);
        var any = Callbacks(options.OnAnyEvent, "CatchAllOptions");
        var catchAll = Handlers(typed[null], "CatchAllHandler").ToArray();
        _any = [.. any, .. catchAll];

        _routes = generic.Select(group => group.Key)
            .Concat(typed.Select(group => group.Key).OfType<Type>())
            .Append(typeof(UserLoggedInContext))
            .Append(typeof(UserLoggedOutContext))
            .Distinct()
            .ToFrozenDictionary(eventType => eventType, eventType =>
            {
                Observer[] named = eventType == typeof(UserLoggedInContext)
                    ? Callbacks(options.OnUserLoggedIn, "NamedOptions")
                    : eventType == typeof(UserLoggedOutContext)
                        ? Callbacks(options.OnUserLoggedOut, "NamedOptions")
                        : [];
                Observer[] route = [.. any, .. named,
                    .. generic[eventType].Select(entry => new Observer("GenericOptions", entry.Callback, null)),
                    .. Handlers(typed[eventType], "TypedHandler"), .. catchAll];
                return route;
            });
    }

    public ReadOnlyMemory<Observer> GetObservers(Type eventType)
        => _routes.TryGetValue(eventType, out var route) ? route : _any;

    private static Observer[] Callbacks<TEvent>(Func<TEvent, Task>? callback, string category)
        where TEvent : IAuthEventContext
        => callback is null
            ? []
            : callback.GetInvocationList().Cast<Func<TEvent, Task>>()
                .Select(entry => new Observer(category, (context, _) => entry((TEvent)context), null)).ToArray();

    private static IEnumerable<Observer> Handlers(IEnumerable<UAuthHandlerSubscription> handlers, string category)
        => handlers.Select(handler => new Observer(category, null, handler));

    internal readonly record struct Observer(
        string Category,
        Func<IAuthEventContext, CancellationToken, Task>? Callback,
        UAuthHandlerSubscription? Handler);
}

internal sealed record UAuthHandlerSubscription(
    Type? EventType,
    Type ImplementationType,
    object Key,
    Func<object, IAuthEventContext, CancellationToken, Task> Invoke);
