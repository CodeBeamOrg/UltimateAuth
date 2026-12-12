namespace CodeBeam.UltimateAuth.Authorization.Contracts;

public sealed class RoleDeleteResult
{
    public RoleId RoleId { get; init; }

    public int RemovedAssignments { get; init; }

    public DateTimeOffset DeletedAt { get; init; }
}
