namespace CodeBeam.UltimateAuth.Users.Contracts;

public sealed record RestoreUserIdentifierRequest
{
    public required Guid Id { get; init; }
}
