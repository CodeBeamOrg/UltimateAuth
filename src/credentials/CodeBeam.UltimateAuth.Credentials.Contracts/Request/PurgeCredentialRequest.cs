namespace CodeBeam.UltimateAuth.Credentials.Contracts;

public sealed record PurgeCredentialRequest
{
    public required Guid Id { get; init; }
}
