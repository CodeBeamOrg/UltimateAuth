namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Observes an UltimateAuth server event of the specified type.</summary>
/// <typeparam name="TEvent">The observation type.</typeparam>
/// <remarks>Observers receive event facts and cannot return an authentication or authorization decision.</remarks>
public interface IUAuthEventHandler<in TEvent> where TEvent : IAuthEventContext
{
    /// <summary>Handles an event observation asynchronously.</summary>
    /// <param name="context">The observation and its occurrence metadata.</param>
    /// <param name="cancellationToken">The token supplied by the caller for observer execution.</param>
    Task HandleAsync(TEvent context, CancellationToken cancellationToken);
}

/// <summary>Observes UltimateAuth server events regardless of their concrete type.</summary>
/// <remarks>Observers can read common occurrence metadata directly and cannot return a security decision.</remarks>
public interface IUAuthEventHandler
{
    /// <summary>Handles an event observation asynchronously.</summary>
    /// <param name="context">The observation and its occurrence metadata.</param>
    /// <param name="cancellationToken">The token supplied by the caller for observer execution.</param>
    Task HandleAsync(IAuthEventContext context, CancellationToken cancellationToken);
}
