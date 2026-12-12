namespace CodeBeam.UltimateAuth.Core.Abstractions;

// TODO: Add IQueryStore
public interface IVersionedStore<TEntity, TKey>
{
    Task<TEntity?> GetAsync(TKey key, CancellationToken ct = default);

    Task<bool> ExistsAsync(TKey key, CancellationToken ct = default);

    Task AddAsync(TEntity entity, CancellationToken ct = default);

    Task SaveAsync(TEntity entity, long expectedVersion, CancellationToken ct = default);
}
