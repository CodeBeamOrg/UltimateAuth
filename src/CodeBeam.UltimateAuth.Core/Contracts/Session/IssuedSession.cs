using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Core.Contracts;

/// <summary>
/// Represents the result of a session issuance operation.
/// </summary>
public sealed class IssuedSession
{
    /// <summary>
    /// The issued domain session.
    /// </summary>
    public required UAuthSession Session { get; init; }

    /// <summary>
    /// Populated only for opaque credential sessions.
    /// Metadata-only sessions never expose an opaque grant.
    /// </summary>
    public string? OpaqueSessionId { get; init; }

    public bool IsMetadataOnly => Session.IsMetadataOnly;
}
