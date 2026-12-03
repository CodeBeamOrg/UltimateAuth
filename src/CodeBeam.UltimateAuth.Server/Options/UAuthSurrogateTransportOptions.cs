using CodeBeam.UltimateAuth.Server.Domain;

namespace CodeBeam.UltimateAuth.Server.Options;

/// <summary>
/// Configures how authentication grants are delivered to clients.
/// </summary>
/// <remarks>
/// Delivery settings do not control grant issuance, token format, validation, or authentication mode.
///
/// The effective authentication mode determines which grants exist and which delivery configurations are supported.
/// </remarks>
public sealed class UAuthSurrogateTransportOptions
{
    /// <summary>
    /// Gets or sets the default delivery mode for grants issued by the authentication mode.
    /// </summary>
    /// <remarks>
    /// Null uses authentication mode and application profile defaults. Individual grant settings take precedence.
    /// </remarks>
    public SurrogateTransport? Default { get; set; }

    /// <summary>
    /// Configures delivery of the session grant.
    /// </summary>
    public SurrogateTransportOptions SessionId { get; set; } = new();

    /// <summary>
    /// Configures delivery of the access token grant.
    /// </summary>
    public SurrogateTransportOptions AccessToken { get; set; } = new();

    /// <summary>
    /// Configures delivery of the refresh token grant.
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
