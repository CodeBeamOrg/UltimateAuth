using CodeBeam.UltimateAuth.Core.Contracts;

namespace CodeBeam.UltimateAuth.Core.Options;

// TODO: Add rotate on refresh (especially for Hybrid). Default behavior should be single session in chain for Hybrid, but can be configured.
// And add RotateAsync method.

/// <summary>
/// Defines configuration settings that control the lifecycle, security behavior, and device constraints of UltimateAuth
/// session management.
/// 
/// These values influence how sessions are created, refreshed, expired, revoked, and grouped into device chains.
/// </summary>
public sealed class UAuthSessionOptions
{
    [Obsolete("Use Token.SessionIdLifetime instead. This property has no effect and will be removed in a future version.")]
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromDays(7);

    /// <summary>
    /// Maximum absolute lifetime a session may have, even when
    /// sliding expiration is enabled. If null, no hard cap
    /// is applied.
    /// </summary>
    public TimeSpan? MaxLifetime { get; set; }

    /// <summary>
    /// When enabled, each refresh extends the session's expiration,
    /// allowing continuous usage until MaxLifetime or idle rules apply.
    /// On PureOpaque (or one token usage) mode, each touch restarts the session lifetime.
    /// </summary>
    public bool SlidingExpiration { get; set; } = true;

    /// <summary>
    /// Maximum allowed idle time before the session becomes invalid.
    /// If null or zero, idle expiration is disabled entirely.
    /// </summary>
    public TimeSpan? IdleTimeout { get; set; }

    // TODO: Implement this option on PureJwt mode.
    /// <summary>
    /// Minimum interval between LastSeenAt updates.
    /// Prevents excessive writes under high traffic.
    /// </summary>
    public TimeSpan? TouchInterval { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Maximum number of session rotations within a single chain.
    /// Used for cleanup, replay protection, and analytics.
    /// </summary>
    public int MaxSessionsPerChain { get; set; } = 100;

    // TODO: Implement these.
    ///// <summary>
    ///// Enables binding sessions to the user's IP address.
    ///// When enabled, IP mismatches can invalidate a session.
    ///// 
    ///// NOTE:
    ///// Enforcement is not active in v0.0.1.
    ///// This option is reserved for future security policies.
    ///// </summary>
    //public bool EnableIpBinding { get; set; } = false;

    ///// <summary>
    ///// Enables binding sessions to the user's User-Agent header.
    ///// When enabled, UA mismatches can invalidate a session.
    ///// 
    ///// NOTE:
    ///// Enforcement is not active in v0.0.1.
    ///// This option is reserved for future security policies.
    ///// </summary>
    //public bool EnableUserAgentBinding { get; set; } = false;

    /// <summary>
    /// Gets or sets the behavior when an authentication session is used by a mismatched device.
    /// </summary>
    public DeviceMismatchBehavior DeviceMismatchBehavior { get; set; } = DeviceMismatchBehavior.Reject;

    internal UAuthSessionOptions Clone() => new()
    {
        SlidingExpiration = SlidingExpiration,
        IdleTimeout = IdleTimeout,
        MaxLifetime = MaxLifetime,
        TouchInterval = TouchInterval,
        DeviceMismatchBehavior = DeviceMismatchBehavior,
        MaxSessionsPerChain = MaxSessionsPerChain,
        //EnableIpBinding = EnableIpBinding,
        //EnableUserAgentBinding = EnableUserAgentBinding
    };
}
