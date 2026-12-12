namespace CodeBeam.UltimateAuth.Users.Contracts;

public sealed record PurgeProfileRequest
{
    public required ProfileKey ProfileKey { get; init; }
}
