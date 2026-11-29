using System.Text.Json.Serialization;

namespace CodeBeam.UltimateAuth.Client;

/// <summary>
/// Represents an HTTP response from an application resource.
/// </summary>
public sealed class UAuthResourceTransportResult
{
    [JsonPropertyName("ok")]
    public bool Ok { get; init; }

    [JsonPropertyName("retryAfter")]
    public string? RetryAfter { get; init; }

    [JsonPropertyName("status")]
    public int Status { get; init; }

    [JsonPropertyName("body")]
    public string? Body { get; init; }

    [JsonPropertyName("contentType")]
    public string? ContentType { get; init; }

    /// <summary>
    /// Indicates whether the server rejected the request before endpoint execution.
    /// </summary>
    [JsonPropertyName("authRecovery")]
    public string? AuthRecovery { get; init; }

    [JsonIgnore]
    public bool CanRecoverAuthentication => Status == 401 && string.Equals(AuthRecovery, "challenge", StringComparison.Ordinal);
}
