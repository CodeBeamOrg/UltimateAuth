using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Core.Contracts;

public sealed record RefreshTokenRotationContext
{
    public string RefreshToken { get; init; } = default!;
    public DateTimeOffset Now { get; init; }
    public required DeviceContext Device { get; init; }
    public AuthSessionId? ExpectedSessionId { get; init; } // For Hybrid

    /// <summary>
    /// Optional verified authentication identity that must match the refresh token owner and its authentication binding.
    /// </summary>
    public RefreshIdentityBinding? ExpectedIdentity { get; init; }

    public SessionValidationResult? SessionValidation { get; init; }

    public SessionTouchMode TouchMode { get; init; } = SessionTouchMode.IfNeeded;
}
