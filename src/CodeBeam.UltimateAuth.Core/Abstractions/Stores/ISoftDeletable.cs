namespace CodeBeam.UltimateAuth.Core.Abstractions;

public interface ISoftDeletable<T> : ISoftDeleteState where T : ISoftDeletable<T>
{
    T MarkDeleted(DateTimeOffset now);

    T Restore(DateTimeOffset now);
}
