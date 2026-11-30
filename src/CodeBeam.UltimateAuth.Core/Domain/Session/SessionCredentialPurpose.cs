namespace CodeBeam.UltimateAuth.Core.Domain;

/// <summary>
/// Defines whether a persisted session can authenticate an opaque credential or only represents JWT lineage.
/// </summary>
public enum SessionCredentialPurpose
{
    /// <summary>
    /// The session ID is an opaque authentication credential.
    /// </summary>
    Opaque = 0,

    /// <summary>
    /// The session ID is a non-secret correlation identifier.
    /// It cannot authenticate an opaque request.
    /// </summary>
    MetadataOnly = 1
}
