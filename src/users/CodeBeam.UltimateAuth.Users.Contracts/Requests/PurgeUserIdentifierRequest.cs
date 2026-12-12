namespace CodeBeam.UltimateAuth.Users.Contracts;

public sealed record PurgeUserIdentifierRequest
{
    public required Guid Id { get; init; }
}
