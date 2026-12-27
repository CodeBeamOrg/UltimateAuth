using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Client;

/// <summary>
/// Represents the result of an UltimateAuth session or token refresh operation.
/// </summary>
public sealed record RefreshResult
{
    /// <summary>Gets the machine-readable reason for a failed or skipped refresh, when available.</summary>
    public string? ErrorCode { get; init; }
    /// <summary>Gets the suggested wait before another refresh attempt, when available.</summary>
    public TimeSpan? RetryAfter { get; init; }
    /// <summary>
    /// Gets a value indicating whether the refresh operation completed successfully.
    /// </summary>
    public bool IsSuccess { get; init; }

    /// <summary>
    /// Gets the status code associated with the refresh operation.
    /// </summary>
    public int Status { get; init; }

    /// <summary>
    /// Gets the semantic outcome of the refresh operation.
    /// </summary>
    public RefreshOutcome Outcome { get; init; }
}
