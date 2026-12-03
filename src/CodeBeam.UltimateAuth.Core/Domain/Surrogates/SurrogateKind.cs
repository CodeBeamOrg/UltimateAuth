namespace CodeBeam.UltimateAuth.Core.Domain;

/// <summary>
/// Identifies the kind of secondary authentication data used to maintain authentication continuity.
/// </summary>
public enum SurrogateKind
{
    /// <summary>
    /// An authentication-capable session identifier.
    /// Metadata-only session identifiers are not surrogates.
    /// </summary>
    SessionId = 0,

    /// <summary>
    /// A token used to authenticate subsequent requests.
    /// </summary>
    AccessToken = 10,

    /// <summary>
    /// A token used to renew authentication without presenting the original credential again.
    /// </summary>
    RefreshToken = 20
}
