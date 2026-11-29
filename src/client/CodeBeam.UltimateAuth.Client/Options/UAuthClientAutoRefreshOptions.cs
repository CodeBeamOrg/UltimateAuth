namespace CodeBeam.UltimateAuth.Client.Options;

/// <summary>
/// Controls automatic background refresh behavior.
/// This does NOT guarantee session continuity.
/// </summary>
public sealed class UAuthClientAutoRefreshOptions
{
    /// <summary>
    /// Enables independent background refresh coordination.
    /// Default is false.
    /// </summary>
    public bool Background { get; set; }

    /// <summary>
    /// Enables automatic authentication recovery following a recoverable authentication failure.
    /// Enabled by default.
    /// </summary>
    public bool Reactive { get; set; } = true;

    /// <summary>
    /// Enables expiration-aware access token refresh before authenticated requests.
    /// Enabled by default.
    /// </summary>
    public bool Proactive { get; set; } = true;

    /// <summary>
    /// Defines the refresh eligibility interval when no managed JWT access token is available.
    /// Applies to proactive and background refresh.
    /// Defaults to five minutes after client configuration.
    /// </summary>
    public TimeSpan? Interval { get; set; }

    /// <summary>
    /// Defines how long before JWT expiration authentication becomes eligible for refresh.
    /// Applies to proactive and background refresh.
    /// Defaults to one minute.
    /// </summary>
    public TimeSpan RefreshBeforeExpiration { get; set; } = TimeSpan.FromMinutes(1);

    // TODO: Future enhancement: Add jitter to avoid synchronized refresh storms in multi-tab scenarios.
    ///// <summary>
    ///// Optional jitter to avoid synchronized refresh storms.
    ///// </summary>
    //public TimeSpan? Jitter { get; set; }
}
