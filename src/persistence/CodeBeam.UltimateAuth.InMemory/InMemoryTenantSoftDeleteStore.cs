using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.InMemory;

public abstract class InMemoryTenantSoftDeleteStore<TEntity, TKey> : InMemoryTenantVersionedStore<TEntity, TKey>, ISoftDeleteStore<TEntity, TKey>
    where TEntity : class, IVersionedEntity, IEntitySnapshot<TEntity>, ITenantEntity, ISoftDeletable<TEntity>
    where TKey : notnull, IEquatable<TKey>
{
    protected InMemoryTenantSoftDeleteStore(TenantExecutionContext tenant, InMemoryAtomicContextAccessor atomicContext)
        : base(tenant, atomicContext)
    {
    }

    protected virtual void BeforeRestore(TEntity entity) { }

    protected virtual void BeforePurge(TEntity entity) { }

    protected override void ValidateAdd(TEntity entity)
    {
        base.ValidateAdd(entity);

        if (entity.IsDeleted)
        {
            throw new UAuthConflictException("cannot_add_deleted_entity");
        }
    }

    public override Task SaveAsync(TEntity entity, long expectedVersion, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        lock (SyncRoot)
        {
            if (!TryGet(GetKey(entity), out var current) || current is null)
            {
                throw new UAuthNotFoundException($"{typeof(TEntity).Name} not found.");
            }

            if (current.Version != expectedVersion)
            {
                throw new UAuthConcurrencyException($"{typeof(TEntity).Name} version conflict.");
            }

            if (current.IsDeleted)
            {
                throw new UAuthConflictException("cannot_update_deleted_entity");
            }

            if (current.DeletedAt != entity.DeletedAt)
            {
                throw new UAuthConflictException("invalid_lifecycle_transition");
            }

            return base.SaveAsync(entity, expectedVersion, ct);
        }
    }

    public Task DeleteAsync(TKey key, long expectedVersion, DateTimeOffset now, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        UpdateCore(key, expectedVersion,
            current =>
            {
                if (current.IsDeleted)
                    return null;

                return current.MarkDeleted(now);
            });

        return Task.CompletedTask;
    }

    public Task RestoreAsync(TKey key, long expectedVersion, DateTimeOffset now, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        UpdateCore(key, expectedVersion,
            current =>
            {
                if (!current.IsDeleted)
                    return null;

                BeforeRestore(current.Snapshot());

                return current.Restore(now);
            });

        return Task.CompletedTask;
    }

    public Task PurgeAsync(TKey key, long expectedVersion, DateTimeOffset deletedBeforeOrAt, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        RemoveCore(key, expectedVersion,
            current =>
            {
                if (current.DeletedAt is not { } deletedAt)
                {
                    throw new UAuthConflictException("entity_not_deleted");
                }

                if (deletedAt > deletedBeforeOrAt)
                {
                    throw new UAuthConflictException("purge_minimum_deletion_age_not_met");
                }

                BeforePurge(current);
            });

        return Task.CompletedTask;
    }
}
