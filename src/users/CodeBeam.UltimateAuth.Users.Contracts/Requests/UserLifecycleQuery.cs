using CodeBeam.UltimateAuth.Core.Contracts;

namespace CodeBeam.UltimateAuth.Users.Contracts;

public sealed record UserLifecycleQuery : PageRequest
{
    public SoftDeleteFilter DeletionFilter { get; init; } = SoftDeleteFilter.ExcludeDeleted;
    public UserStatus? Status { get; init; }
}
