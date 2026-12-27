namespace CodeBeam.UltimateAuth.Client.Events;

/// <summary>Publishes scoped authentication lifecycle events to asynchronous subscribers.</summary>
public interface IUAuthClientEvents
{
    /// <summary>Occurs when an authentication lifecycle event is published.</summary>
    event Func<UAuthStateEventArgs, Task>? StateChanged;
    /// <summary>Publishes an authentication lifecycle event with a typed payload.</summary>
    /// <typeparam name="TPayload">The type of the event payload.</typeparam>
    /// <param name="args">The event, its state handling mode, and its payload.</param>
    Task PublishAsync<TPayload>(UAuthStateEventArgs<TPayload> args);
    /// <summary>Publishes an authentication lifecycle event to the current subscribers.</summary>
    /// <param name="args">The event and its requested state handling mode.</param>
    /// <remarks>The built-in publisher awaits each subscriber in registration order. A subscriber failure ends publication and propagates to the caller.</remarks>
    Task PublishAsync(UAuthStateEventArgs args);
}
