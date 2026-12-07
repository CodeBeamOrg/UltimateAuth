using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Users.Contracts;

public sealed record UserProfileQuery : PageRequest
{
    public UserKey? UserKey { get; init; }
    public SoftDeleteFilter DeletionFilter { get; init; } = SoftDeleteFilter.ExcludeDeleted;
    public ProfileKey? ProfileKey { get; set; }
}
