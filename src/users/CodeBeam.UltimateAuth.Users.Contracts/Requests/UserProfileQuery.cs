using CodeBeam.UltimateAuth.Core.Contracts;

namespace CodeBeam.UltimateAuth.Users.Contracts;

public sealed record UserProfileQuery : PageRequest
{
    public SoftDeleteFilter DeletionFilter { get; init; } = SoftDeleteFilter.ExcludeDeleted;
    public ProfileKey? ProfileKey { get; set; }
}
