namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Optional application-wide callbacks for the server events UltimateAuth currently publishes.</summary>
/// <remarks>
/// The server snapshots global subscriptions when the first dispatcher is resolved.
/// Configure subscriptions on the global server options. Effective mode options do not select observers.
/// Delivery is sequential, awaited, in-process and best effort. Event contexts can contain sensitive data.
/// </remarks>
public class UAuthEvents
{
    private readonly List<(Type EventType, Func<IAuthEventContext, CancellationToken, Task> Callback)> _subscriptions = [];

    /// <summary>
    /// Invoked first for each event published through the server dispatcher.
    /// </summary>
    public Func<IAuthEventContext, Task>? OnAnyEvent { get; set; }

    /// <summary>
    /// Invoked following successful server-side login issuance.
    /// </summary>
    public Func<UserLoggedInContext, Task>? OnUserLoggedIn { get; set; }

    /// <summary>
    /// Invoked after an explicit session-lineage logout or refresh-family revocation command completes with validated proof.
    /// </summary>
    public Func<UserLoggedOutContext, Task>? OnUserLoggedOut { get; set; }

    /// <summary>Appends a callback for the exact concrete event type.</summary>
    /// <typeparam name="TEvent">A concrete server event type.</typeparam>
    /// <param name="callback">The asynchronous observer.</param>
    public void On<TEvent>(Func<TEvent, Task> callback) where TEvent : IAuthEventContext
    {
        ArgumentNullException.ThrowIfNull(callback);
        RequireConcreteEventType(typeof(TEvent));

        foreach (Func<TEvent, Task> entry in callback.GetInvocationList())
            _subscriptions.Add((typeof(TEvent), (context, _) => entry((TEvent)context)));
    }

    /// <summary>Appends a cancellation-aware callback for the exact concrete event type.</summary>
    /// <typeparam name="TEvent">A concrete server event type.</typeparam>
    /// <param name="callback">The asynchronous observer and its cooperative delivery token.</param>
    public void On<TEvent>(Func<TEvent, CancellationToken, Task> callback) where TEvent : IAuthEventContext
    {
        ArgumentNullException.ThrowIfNull(callback);
        RequireConcreteEventType(typeof(TEvent));

        foreach (Func<TEvent, CancellationToken, Task> entry in callback.GetInvocationList())
            _subscriptions.Add((typeof(TEvent), (context, ct) => entry((TEvent)context, ct)));
    }

    internal (Type EventType, Func<IAuthEventContext, CancellationToken, Task> Callback)[] GetSubscriptions()
        => _subscriptions.ToArray();

    internal UAuthEvents Clone()
    {
        var clone = new UAuthEvents
        {
            OnAnyEvent = OnAnyEvent,
            OnUserLoggedIn = OnUserLoggedIn,
            OnUserLoggedOut = OnUserLoggedOut
        };
        clone._subscriptions.AddRange(_subscriptions);
        return clone;
    }

    internal static void RequireConcreteEventType(Type eventType)
    {
        if (eventType.IsInterface || eventType.IsAbstract)
            throw new ArgumentException("An exact event subscription requires a concrete event type. Use a catch-all subscription to observe all events.", nameof(eventType));
    }
}
