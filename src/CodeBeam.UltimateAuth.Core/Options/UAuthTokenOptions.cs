namespace CodeBeam.UltimateAuth.Core.Options;

/// <summary>
/// Configuration settings for access and refresh token behavior
/// within UltimateAuth. Includes JWT and opaque token generation,
/// lifetimes, and cryptographic settings.
/// </summary>
public sealed class UAuthTokenOptions
{
    [Obsolete("Credential format is determined by the authentication mode.")]
    public bool IssueJwt { get; set; } = true;

    [Obsolete("Credential format is determined by the authentication mode.")]
    public bool IssueOpaque { get; set; } = true;

    [Obsolete("Use IssueRefreshToken instead.")]
    public bool IssueRefresh
    {
        get => IssueRefreshToken;
        set => IssueRefreshToken = value;
    }

    [Obsolete("JWT ID claims are generated automatically.")]
    public bool AddJwtIdClaim { get; set; } = true;

    public bool IssueRefreshToken { get; set; } = true;

    /// <summary>
    /// Lifetime of a session identified by a session ID.
    /// Applies to both opaque and metadata-only sessions. Has no effect on PureJwt mode, which does not use session IDs.
    /// </summary>
    public TimeSpan SessionIdLifetime { get; set; } = TimeSpan.FromDays(7);

    /// <summary>
    /// Lifetime of access tokens (JWT or opaque).
    /// Short lifetimes improve security but require more frequent refreshes. Has no effect on PureOpaque mode, which uses session id instead of access tokens.
    /// </summary>
    public TimeSpan AccessTokenLifetime { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Lifetime of refresh tokens, used in PKCE or session rotation flows.
    /// Has no effect on PureOpaque mode, which does not use refresh tokens.
    /// </summary>
    public TimeSpan RefreshTokenLifetime { get; set; } = TimeSpan.FromDays(7);

    /// <summary>
    /// Number of bytes of randomness used when generating opaque token IDs.
    /// Larger values increase entropy and reduce collision risk.
    /// </summary>
    public int OpaqueIdBytes { get; set; } = 32;

    /// <summary>
    /// Defines the time window after a refresh token has been consumed during which another use of the same token may be treated as a
    /// concurrent duplicate request rather than a confirmed replay.
    ///
    /// The duplicate request is still rejected; this option only controls whether the token family is revoked as a replay response.
    /// </summary>
    public TimeSpan RefreshTokenConcurrentRequestWindow { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Value assigned to the JWT "iss" (issuer) claim.
    /// Identifies the authority that issued the token.
    /// </summary>
    public string Issuer { get; set; } = "UAuth";

    /// <summary>
    /// Value assigned to the JWT "aud" (audience) claim.
    /// Controls which clients or APIs are permitted to consume the token.
    /// </summary>
    public string Audience { get; set; } = "UAuthClient";

    /// <summary>
    /// Optional key identifier to select signing key.
    /// If null, default key will be used.
    /// </summary>
    public string? KeyId { get; set; }

    internal UAuthTokenOptions Clone() => new()
    {
        SessionIdLifetime = SessionIdLifetime,
        AccessTokenLifetime = AccessTokenLifetime,
        RefreshTokenLifetime = RefreshTokenLifetime,
        IssueRefreshToken = IssueRefreshToken,
        OpaqueIdBytes = OpaqueIdBytes,
        Issuer = Issuer,
        Audience = Audience,
        KeyId = KeyId,
        RefreshTokenConcurrentRequestWindow = RefreshTokenConcurrentRequestWindow
    };
}
