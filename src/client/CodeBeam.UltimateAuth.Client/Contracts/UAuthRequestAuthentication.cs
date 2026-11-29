namespace CodeBeam.UltimateAuth.Client;

/// <summary>
/// Determines whether automatic authentication recovery is permitted for a request.
/// </summary>
public enum UAuthRequestAuthentication
{
    /// <summary>
    /// Automatic authentication recovery is not permitted.
    /// </summary>
    None = 0,

    /// <summary>
    /// Authentication recovery is permitted and the original request is automatically replayed.
    /// </summary>
    Recoverable = 10,
}
