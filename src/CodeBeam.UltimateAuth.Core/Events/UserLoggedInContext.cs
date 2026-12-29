using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Describes successful server-side authentication issuance.</summary>
/// <remarks>
/// Publication follows successful return from the login atomic executor. An enclosing transaction can
/// still be pending. Publication can occur before response credentials are written or received.
/// <see cref="LoggedInAt"/> records the login operation time. <see cref="SessionId"/> is absent in
/// PureJwt and may be a credential in other modes. <see cref="Device"/> can include an IP address
/// and device attributes. Use an allowlisted projection when recording event data.
/// </remarks>
public sealed class UserLoggedInContext : IAuthEventContext
{
    public TenantKey Tenant { get; }
    public UserKey UserKey { get; }
    public DateTimeOffset LoggedInAt { get; }

    public DeviceContext? Device { get; }
    public AuthSessionId? SessionId { get; }

    public UserLoggedInContext(
        TenantKey tenant,
        UserKey userKey,
        DateTimeOffset at,
        DeviceContext? device = null,
        AuthSessionId? sessionId = null)
    {
        Tenant = tenant;
        UserKey = userKey;
        LoggedInAt = at;
        Device = device;
        SessionId = sessionId;
    }
}
