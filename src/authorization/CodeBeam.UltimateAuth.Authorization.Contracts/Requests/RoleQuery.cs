using CodeBeam.UltimateAuth.Core.Contracts;

namespace CodeBeam.UltimateAuth.Authorization.Contracts;

public sealed record RoleQuery : PageRequest
{
    public string? Search { get; set; }
    public SoftDeleteFilter DeletionFilter { get; init; } = SoftDeleteFilter.ExcludeDeleted;
}