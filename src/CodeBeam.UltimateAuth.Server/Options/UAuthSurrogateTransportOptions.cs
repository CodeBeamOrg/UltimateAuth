using CodeBeam.UltimateAuth.Server.Domain;

namespace CodeBeam.UltimateAuth.Server.Options;

/// <summary>
/// Configures how authentication surrogates are transported between the server and client applications.
/// </summary>
/// <remarks>
/// The effective authentication mode determines which surrogate kinds are supported and their token formats.
///
/// Transport settings determine how those surrogates are carried.
/// They do not change token issuance, validation requirements or authentication mode semantics.
/// </remarks>
public sealed class UAuthSurrogateTransportOptions
{
    /// <summary>
    /// Gets or sets the default transport for supported surrogates.
    /// </summary>
    /// <remarks>
    /// Null uses authentication mode and application profile defaults.
    /// Individual surrogate transport settings take precedence.
    /// </remarks>
    public SurrogateTransport? Default { get; set; }

    /// <summary>
    /// Configures transport of the session identifier when it is used as an authentication surrogate.
    /// </summary>
    public SurrogateTransportOptions SessionId { get; set; } = new();

    /// <summary>
    /// Configures transport of the access token when it is used as an authentication surrogate.
    /// </summary>
    public SurrogateTransportOptions AccessToken { get; set; } = new();

    /// <summary>
    /// Configures transport of the refresh token when it is used as an authentication surrogate.
    /// </summary>
    public SurrogateTransportOptions RefreshToken { get; set; } = new();

    internal UAuthSurrogateTransportOptions Clone() => new()
    {
        Default = Default,
        SessionId = SessionId.Clone(),
        AccessToken = AccessToken.Clone(),
        RefreshToken = RefreshToken.Clone()
    };
}
