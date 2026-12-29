using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Describes a successful explicit session-lineage logout command with an available flow user.</summary>
/// <remarks>
/// The command can complete without changing session state. The session ID identifies the initiating
/// session and can be sensitive. The callback runs before HTTP cookie deletion.
/// Bulk logout, administrative revocation, JWT refresh-token logout, and automatic invalidation do not
/// publish this context. <see cref="LoggedOutAt"/> records the logout operation time.
/// </remarks>
public sealed class UserLoggedOutContext : IAuthEventContext
{
    public TenantKey Tenant { get; }
    public UserKey UserKey { get; }
    public DateTimeOffset LoggedOutAt { get; }

    public AuthSessionId? SessionId { get; }
    public LogoutReason Reason { get; }

    public UserLoggedOutContext(
        TenantKey tenant,
        UserKey userKey,
        DateTimeOffset at,
        LogoutReason reason,
        AuthSessionId? sessionId = null)
    {
        Tenant = tenant;
        UserKey = userKey;
        LoggedOutAt = at;
        Reason = reason;
        SessionId = sessionId;
    }
}
