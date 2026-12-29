using CodeBeam.UltimateAuth.Core.Events;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace CodeBeam.UltimateAuth.Server.Events;

internal sealed class UAuthEventDispatcher(
    UAuthEventSubscriptions subscriptions,
    IServiceProvider services,
    ILogger<UAuthEventDispatcher> logger)
{
    private static readonly AsyncLocal<Delivery?> CurrentDelivery = new();

    public bool HasObservers<TEvent>() where TEvent : IAuthEventContext
        => !subscriptions.GetObservers(typeof(TEvent)).IsEmpty;

    public Task DispatchAsync(IAuthEventContext context)
    {
        var eventType = context.GetType();
        var observers = subscriptions.GetObservers(eventType);
        if (observers.IsEmpty)
            return Task.CompletedTask;

        if (CurrentDelivery.Value is { Active: true })
        {
            Report(eventType, "Dispatch", null, "ReentrySuppressed", canceled: false);
            return Task.CompletedTask;
        }

        return DeliverAsync(context, eventType, observers);
    }

    private async Task DeliverAsync(IAuthEventContext context, Type eventType, ReadOnlyMemory<UAuthEventSubscriptions.Observer> observers)
    {
        var previous = CurrentDelivery.Value;
        var delivery = new Delivery();
        CurrentDelivery.Value = delivery;
        try
        {
            for (var i = 0; i < observers.Length; i++)
                await ObserveAsync(context, eventType, observers.Span[i]);
        }
        finally
        {
            delivery.Active = false;
            CurrentDelivery.Value = previous;
        }
    }

    private async Task ObserveAsync(IAuthEventContext context, Type eventType, UAuthEventSubscriptions.Observer observer)
    {
        var handler = observer.Handler;
        object? instance = null;
        if (handler is not null)
        {
            try
            {
                instance = services.GetRequiredKeyedService(handler.ImplementationType, handler.Key);
            }
            catch (Exception error)
            {
                Report(eventType, observer.Category, handler.ImplementationType, "Activation", error is OperationCanceledException);
                return;
            }
        }

        try
        {
            // Delivery runs after the operation boundary and does not inherit request cancellation.
            if (handler is null)
                await observer.Callback!(context, CancellationToken.None);
            else
                await handler.Invoke(instance!, context, CancellationToken.None);
        }
        catch (Exception error)
        {
            Report(eventType, observer.Category, handler?.ImplementationType, "Invocation", error is OperationCanceledException);
        }
    }

    private void Report(Type eventType, string category, Type? handler, string stage, bool canceled)
    {
        try
        {
            logger.LogWarning(
                new EventId(1, "UAuthObserverDelivery"),
                "UltimateAuth observer delivery issue. Event {EventType}, category {ObserverCategory}, handler {HandlerType}, stage {Stage}, canceled {Canceled}.",
                eventType.FullName, category, handler?.FullName, stage, canceled);
        }
        catch (Exception)
        {
            // Application logging providers cannot change the authentication outcome.
        }
    }

    private sealed class Delivery
    {
        public volatile bool Active = true;
    }
}
