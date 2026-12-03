namespace CodeBeam.UltimateAuth.Server.Domain;

/// <summary>
/// Defines how an authentication surrogate is transported between applications over HTTP.
/// </summary>
public enum SurrogateTransport
{
    /// <summary>
    /// The surrogate is not delivered.
    /// </summary>
    None = 0,

    /// <summary>
    /// The surrogate is delivered through an HTTP cookie.
    /// </summary>
    Cookie = 10,

    /// <summary>
    /// The surrogate is delivered through an HTTP response header.
    /// </summary>
    Header = 20,

    /// <summary>
    /// The surrogate is delivered in the HTTP response body.
    /// </summary>
    Body = 30
}
