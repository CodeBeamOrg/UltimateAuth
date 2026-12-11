namespace CodeBeam.UltimateAuth.Authorization.Contracts;

public sealed record DeleteRoleRequest
{
    public required RoleId Id { get; init; }
}
