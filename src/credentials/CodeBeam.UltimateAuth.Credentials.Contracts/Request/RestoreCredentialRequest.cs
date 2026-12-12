namespace CodeBeam.UltimateAuth.Credentials.Contracts;

public sealed record RestoreCredentialRequest
{
    public required Guid Id { get; init; }
}
