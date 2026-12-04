namespace CodeBeam.UltimateAuth.Core.Abstractions;

public interface ISoftDeleteStore<TEntity, TKey> where TEntity : ISoftDeletable<TEntity>
{
    Task DeleteAsync(TKey key, long expectedVersion, DateTimeOffset now, CancellationToken ct = default);

    Task RestoreAsync(TKey key, long expectedVersion, DateTimeOffset now, CancellationToken ct = default);

    Task PurgeAsync(TKey key, long expectedVersion, DateTimeOffset deletedBeforeOrAt, CancellationToken ct = default);
}
