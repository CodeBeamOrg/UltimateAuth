using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Contracts;

/// <summary>
/// Represents the verified authentication identity that a refresh operation is expected to preserve.
/// </summary>
/// <remarks>
/// This binding must originate from trusted server-side validation, not directly from client-supplied identity claims.
/// </remarks>
public sealed record RefreshIdentityBinding
{
    public required TenantKey Tenant { get; init; }

    public required UserKey UserKey { get; init; }

    public required DeviceId DeviceId { get; init; }

    public AuthSessionId? SessionId { get; init; }
}
