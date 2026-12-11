namespace CodeBeam.UltimateAuth.Credentials.Contracts;

public sealed record DeleteCredentialRequest
{
    public Guid Id { get; init; }
}
