using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Credentials.Contracts;

public sealed record CredentialInfo : ISoftDeleteState
{
    public Guid Id { get; init; }
    public CredentialType Type { get; init; }

    public CredentialSecurityStatus Status { get; init; }

    public DateTimeOffset CreatedAt { get; init; }

    public DateTimeOffset? LastUsedAt { get; init; }

    public DateTimeOffset? ExpiresAt { get; init; }

    public DateTimeOffset? RevokedAt { get; init; }

    public string? Source { get; init; }

    public long Version { get; init; }

    public DateTimeOffset? DeletedAt { get; init; }

    public bool IsDeleted => DeletedAt.HasValue;
}
