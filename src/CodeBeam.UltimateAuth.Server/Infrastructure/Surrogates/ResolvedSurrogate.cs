using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

/// <summary>
/// Represents a surrogate resolved from an incoming request.
/// </summary>
/// <remarks>
/// Resolution does not establish authenticity or validity.
/// The surrogate and its request context must be validated before being trusted.
/// </remarks>
public sealed class ResolvedSurrogate
{
    public required SurrogateKind Kind { get; init; }

    public required string Value { get; init; }

    public string? TenantId { get; init; }

    public required DeviceInfo Device { get; init; }
}
