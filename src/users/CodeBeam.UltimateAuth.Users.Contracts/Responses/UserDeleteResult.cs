using CodeBeam.UltimateAuth.Core.Contracts;

namespace CodeBeam.UltimateAuth.Users.Contracts;

public sealed record UserDeleteResult
{
    public required bool IsSuccess { get; init; }

    public string? FailureReason { get; init; }

    public static UserDeleteResult Success()
        => new()
        {
            IsSuccess = true
        };

    public static UserDeleteResult NotFound()
        => new()
        {
            IsSuccess = false,
            FailureReason = "User not found."
        };

    public static UserDeleteResult AlreadyDeleted()
        => new()
        {
            IsSuccess = true
        };

    public static UserDeleteResult Failed(string reason)
        => new()
        {
            IsSuccess = false,
            FailureReason = reason
        };
}
