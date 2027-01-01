namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Identifies and timestamps one server event occurrence.</summary>
public sealed class AuthEventMetadata
{
    /// <summary>Creates metadata for one occurrence. The timestamp is normalized to UTC.</summary>
    /// <param name="eventId">A nonempty identifier shared by all observers of the occurrence.</param>
    /// <param name="occurredAt">The time of the observed fact at the boundary defined by its event contract.</param>
    /// <exception cref="ArgumentException"><paramref name="eventId"/> is empty.</exception>
    public AuthEventMetadata(Guid eventId, DateTimeOffset occurredAt)
    {
        if (eventId == Guid.Empty)
            throw new ArgumentException("An event occurrence ID must not be empty.", nameof(eventId));

        EventId = eventId;
        OccurredAt = occurredAt.ToUniversalTime();
    }

    /// <summary>Gets the identifier of this occurrence, shared across its observers.</summary>
    public Guid EventId { get; }

    /// <summary>Gets the UTC time recorded at the producer's observation boundary.</summary>
    /// <remarks>The timestamp provides no guarantee about commit time, response completion, or distributed ordering.</remarks>
    public DateTimeOffset OccurredAt { get; }
}
