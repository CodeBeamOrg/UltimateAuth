namespace CodeBeam.UltimateAuth.Core.Abstractions;

public interface ISoftDeletable<T> where T : ISoftDeletable<T>
{
    bool IsDeleted { get; }

    DateTimeOffset? DeletedAt { get; }

    T MarkDeleted(DateTimeOffset now);

    T Restore(DateTimeOffset now);
}
