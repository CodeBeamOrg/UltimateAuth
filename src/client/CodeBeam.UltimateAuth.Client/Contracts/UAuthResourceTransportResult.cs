using System.Text.Json.Serialization;

namespace CodeBeam.UltimateAuth.Client;

/// <summary>
/// Represents an HTTP response from an application resource.
/// </summary>
public sealed class UAuthResourceTransportResult
{
    /// <summary>Gets whether the transport reported a successful response.</summary>
    [JsonPropertyName("ok")]
    public bool Ok { get; init; }

    /// <summary>Gets the raw Retry-After response header, when present.</summary>
    [JsonPropertyName("retryAfter")]
    public string? RetryAfter { get; init; }

    /// <summary>Gets the HTTP response status code.</summary>
    [JsonPropertyName("status")]
    public int Status { get; init; }

    /// <summary>Gets the response body as text, when available.</summary>
    [JsonPropertyName("body")]
    public string? Body { get; init; }

    /// <summary>Gets the response's Content-Type header, when present.</summary>
    [JsonPropertyName("contentType")]
    public string? ContentType { get; init; }

    /// <summary>
    /// Indicates whether the server rejected the request before endpoint execution.
    /// </summary>
    [JsonPropertyName("authRecovery")]
    public string? AuthRecovery { get; init; }

    /// <summary>Gets whether the response is an HTTP 401 with an explicit authentication recovery challenge.</summary>
    [JsonIgnore]
    public bool CanRecoverAuthentication => Status == 401 && string.Equals(AuthRecovery, "challenge", StringComparison.Ordinal);
}
