namespace CodeBeam.UltimateAuth.Users.Contracts;

public sealed record RestoreProfileRequest
{
    public required ProfileKey ProfileKey { get; init; }
}
