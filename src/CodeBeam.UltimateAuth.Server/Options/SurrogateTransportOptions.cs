using CodeBeam.UltimateAuth.Server.Domain;

namespace CodeBeam.UltimateAuth.Server.Options;

/// <summary>
/// Configures transport of an individual authentication surrogate.
/// </summary>
/// <remarks>
/// These settings override the default surrogate transport configuration.
/// <br/><br/>
/// Surrogate kind, token format, and issuance behavior are determined by the effective authentication mode.
/// </remarks>
public sealed class SurrogateTransportOptions
{
    /// <summary>
    /// Gets or sets the transport mechanism for this surrogate.
    /// </summary>
    /// <remarks>
    /// Null inherits the default transport preference or the authentication mode and application profile defaults.
    /// </remarks>
    public SurrogateTransport? Mode { get; set; }

    /// <summary>
    /// Gets or sets the HTTP response header name when delivery mode is Header.
    /// </summary>
    public string? HeaderName { get; set; }

    /// <summary>
    /// Gets or sets the header value format when delivery mode is Header.
    /// </summary>
    public HeaderValueFormat? HeaderFormat { get; set; }

    internal SurrogateTransportOptions Clone() => new()
    {
        Mode = Mode,
        HeaderName = HeaderName,
        HeaderFormat = HeaderFormat
    };
}
