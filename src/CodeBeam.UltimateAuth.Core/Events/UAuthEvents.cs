namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Optional application-wide callbacks for the server events UltimateAuth currently publishes.</summary>
/// <remarks>
/// The server snapshots global event configuration when the singleton dispatcher is first resolved.
/// Mode-specific effective options do not select callbacks. For each publication, the dispatcher awaits
/// the catch-all callback before the matching dedicated callback and suppresses exceptions from each slot.
/// Use one asynchronous delegate per slot. A multicast delegate exposes only its last returned task.
/// Delivery is in-process and best effort. Event contexts can contain sensitive data.
/// </remarks>
public class UAuthEvents
{
    /// <summary>
    /// Invoked first for each event published through the server dispatcher.
    /// </summary>
    public Func<IAuthEventContext, Task>? OnAnyEvent { get; set; }

    /// <summary>
    /// Invoked following successful server-side login issuance.
    /// </summary>
    public Func<UserLoggedInContext, Task>? OnUserLoggedIn { get; set; }

    /// <summary>
    /// Invoked after the explicit session-lineage logout command succeeds and the flow has a user.
    /// </summary>
    public Func<UserLoggedOutContext, Task>? OnUserLoggedOut { get; set; }

    internal UAuthEvents Clone() => new()
    {
        OnAnyEvent = OnAnyEvent,
        OnUserLoggedIn = OnUserLoggedIn,
        OnUserLoggedOut = OnUserLoggedOut
    };
}
