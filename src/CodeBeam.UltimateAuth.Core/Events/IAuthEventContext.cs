namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Represents an immutable observation from the UltimateAuth server.</summary>
/// <remarks>Event payloads must exclude authentication credentials and unnecessary personal data.</remarks>
public interface IAuthEventContext
{
    /// <summary>Gets the metadata shared by every observer of this occurrence.</summary>
    AuthEventMetadata Metadata { get; }
}
