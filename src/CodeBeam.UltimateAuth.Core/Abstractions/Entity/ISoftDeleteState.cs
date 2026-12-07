namespace CodeBeam.UltimateAuth.Core.Abstractions;

public interface ISoftDeleteState
{
    DateTimeOffset? DeletedAt { get; }

    bool IsDeleted { get; }
}
