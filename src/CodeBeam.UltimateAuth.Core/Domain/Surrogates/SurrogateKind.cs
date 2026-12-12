namespace CodeBeam.UltimateAuth.Core.Domain;

/// <summary>
/// Identifies the kind of authentication surrogate.
/// </summary>
/// <remarks>
/// A surrogate is system-issued secondary authentication data that substitutes for the original credential during subsequent
/// authenticated interactions.
/// <br/><br/>
/// Surrogates are represented by tokens and allow authentication to continue while minimizing exposure of the original credential.
/// </remarks>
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
