using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Errors;
using System.Collections.Concurrent;

namespace CodeBeam.UltimateAuth.InMemory;

public abstract class InMemoryVersionedStore<TEntity, TKey> : IVersionedStore<TEntity, TKey>
    where TEntity : class, IVersionedEntity, IEntitySnapshot<TEntity>
    where TKey : notnull, IEquatable<TKey>
{
    private readonly ConcurrentDictionary<TKey, TEntity> _store = new();

    private readonly InMemoryAtomicContextAccessor _atomicContext;

    protected object SyncRoot { get; } = new();

    protected InMemoryVersionedStore(InMemoryAtomicContextAccessor atomicContext)
    {
        _atomicContext = atomicContext;
    }

    protected abstract TKey GetKey(TEntity entity);

    protected virtual TEntity Snapshot(TEntity entity) => entity.Snapshot();

    protected virtual void ValidateKeyAccess(TKey key) { }

    protected virtual void BeforeAdd(TEntity entity) { }

    protected virtual void BeforeSave(TEntity entity, TEntity current, long expectedVersion)
    {
    }

    protected virtual void ValidateAdd(TEntity entity) { }

    protected virtual void ValidateSave(TEntity entity, long expectedVersion)
    {
    }

    protected virtual void ValidateAccess(TEntity entity) { }

    public Task<TEntity?> GetAsync(TKey key, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        ValidateKeyAccess(key);

        lock (SyncRoot)
        {
            if (!_store.TryGetValue(key, out var entity))
                return Task.FromResult<TEntity?>(null);

            ValidateAccess(entity);

            return Task.FromResult<TEntity?>(Snapshot(entity));
        }
    }

    public Task<bool> ExistsAsync(TKey key, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        ValidateKeyAccess(key);

        lock (SyncRoot)
        {
            if (!_store.TryGetValue(key, out var entity))
                return Task.FromResult(false);

            ValidateAccess(entity);

            return Task.FromResult(true);
        }
    }

    public virtual Task AddAsync(TEntity entity, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        lock (SyncRoot)
        {
            ValidateAccess(entity);
            ValidateAdd(entity);

            if (entity.Version != 0)
            {
                throw new InvalidOperationException($"New {typeof(TEntity).Name} must have version 0.");
            }

            var key = GetKey(entity);
            var snapshot = Snapshot(entity);

            BeforeAdd(snapshot);

            if (!_store.TryAdd(key, snapshot))
            {
                throw new UAuthConflictException($"{typeof(TEntity).Name} already exists.");
            }

            if (_atomicContext.Current is { } atomic)
            {
                atomic.RegisterRollback(() =>
                {
                    lock (SyncRoot)
                    {
                        if (!_store.TryRemove(new KeyValuePair<TKey, TEntity>(key, snapshot)))
                        {
                            throw new UAuthConcurrencyException($"{typeof(TEntity).Name} rollback conflict.");
                        }
                    }
                });
            }
        }

        return Task.CompletedTask;
    }

    public virtual Task SaveAsync(TEntity entity, long expectedVersion, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        lock (SyncRoot)
        {
            ValidateAccess(entity);
            ValidateSave(entity, expectedVersion);

            var key = GetKey(entity);

            UpdateCore(key, expectedVersion,
                current =>
                {
                    var next = Snapshot(entity);
                    BeforeSave(next, current, expectedVersion);

                    return next;
                });
        }

        return Task.CompletedTask;
    }

    protected bool UpdateCore(TKey key, long expectedVersion, Func<TEntity, TEntity?> transition)
    {
        lock (SyncRoot)
        {
            var current = GetRequiredCurrent(key, expectedVersion);

            var next = transition(Snapshot(current));

            if (next is null)
                return false;

            ValidateAccess(next);

            if (!GetKey(next).Equals(key))
            {
                throw new InvalidOperationException("Entity key cannot be changed.");
            }

            next = Snapshot(next);
            next.Version = checked(expectedVersion + 1);

            if (!_store.TryUpdate(key, next, current))
            {
                throw new UAuthConcurrencyException($"{typeof(TEntity).Name} update conflict.");
            }

            if (_atomicContext.Current is { } atomic)
            {
                atomic.RegisterRollback(() =>
                {
                    lock (SyncRoot)
                    {
                        if (!_store.TryUpdate(key, current, next))
                        {
                            throw new UAuthConcurrencyException($"{typeof(TEntity).Name} rollback conflict.");
                        }
                    }
                });
            }

            return true;
        }
    }

    protected void RemoveCore(TKey key, long expectedVersion, Action<TEntity> validate)
    {
        lock (SyncRoot)
        {
            var current = GetRequiredCurrent(key, expectedVersion);

            validate(Snapshot(current));

            if (!_store.TryRemove(new KeyValuePair<TKey, TEntity>(key, current)))
            {
                throw new UAuthConcurrencyException($"{typeof(TEntity).Name} remove conflict.");
            }

            if (_atomicContext.Current is { } atomic)
            {
                atomic.RegisterRollback(() =>
                {
                    lock (SyncRoot)
                    {
                        if (!_store.TryAdd(key, current))
                        {
                            throw new UAuthConcurrencyException($"{typeof(TEntity).Name} rollback conflict.");
                        }
                    }
                });
            }
        }
    }

    private TEntity GetRequiredCurrent(TKey key, long expectedVersion)
    {
        ValidateKeyAccess(key);

        if (!_store.TryGetValue(key, out var current))
        {
            throw new UAuthNotFoundException($"{typeof(TEntity).Name} not found.");
        }

        ValidateAccess(current);

        if (current.Version != expectedVersion)
        {
            throw new UAuthConcurrencyException($"{typeof(TEntity).Name} version conflict.");
        }

        return current;
    }

    protected IReadOnlyList<TEntity> Values()
    {
        lock (SyncRoot)
        {
            return _store.Values.Select(Snapshot).ToList().AsReadOnly();
        }
    }

    protected bool TryGet(TKey key, out TEntity? entity)
    {
        ValidateKeyAccess(key);

        lock (SyncRoot)
        {
            if (!_store.TryGetValue(key, out var current))
            {
                entity = null;
                return false;
            }

            ValidateAccess(current);

            entity = Snapshot(current);
            return true;
        }
    }
}
