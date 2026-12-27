namespace CodeBeam.UltimateAuth.Client;

/// <summary>Represents an authentication lifecycle event and the requested client state handling.</summary>
/// <param name="Type">The lifecycle event that occurred.</param>
/// <param name="RefreshMode">How the client state manager should handle the event.</param>
public abstract record UAuthStateEventArgs(
    UAuthStateEvent Type,
    UAuthStateEventHandlingMode RefreshMode);

/// <summary>Represents an authentication lifecycle event that carries a typed payload.</summary>
/// <typeparam name="TPayload">The type of the data associated with the event.</typeparam>
/// <param name="Type">The lifecycle event that occurred.</param>
/// <param name="RefreshMode">How the client state manager should handle the event.</param>
/// <param name="Payload">The data associated with the event.</param>
public sealed record UAuthStateEventArgs<TPayload>(
    UAuthStateEvent Type,
    UAuthStateEventHandlingMode RefreshMode,
    TPayload Payload)
    : UAuthStateEventArgs(Type, RefreshMode);

/// <summary>Represents an authentication lifecycle event that carries no additional data.</summary>
/// <param name="Type">The lifecycle event that occurred.</param>
/// <param name="RefreshMode">How the client state manager should handle the event.</param>
public sealed record UAuthStateEventArgsEmpty(
    UAuthStateEvent Type,
    UAuthStateEventHandlingMode RefreshMode)
    : UAuthStateEventArgs(Type, RefreshMode);
