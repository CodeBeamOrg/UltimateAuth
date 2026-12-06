using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.InMemory;

internal sealed class InMemoryUAuthAtomicExecutor : IUAuthAtomicExecutor
{
    private readonly InMemoryAtomicCoordinator _coordinator;
    private readonly InMemoryAtomicContextAccessor _contextAccessor;

    public InMemoryUAuthAtomicExecutor(InMemoryAtomicCoordinator coordinator, InMemoryAtomicContextAccessor contextAccessor)
    {
        _coordinator = coordinator;
        _contextAccessor = contextAccessor;
    }

    public Task ExecuteAsync(Func<CancellationToken, Task> operation, CancellationToken ct = default)
    {
        return ExecuteAsync(operation, UAuthAtomicRequirement.Default, ct);
    }

    public Task<TResult> ExecuteAsync<TResult>(Func<CancellationToken, Task<TResult>> operation, CancellationToken ct = default)
    {
        return ExecuteAsync(operation, UAuthAtomicRequirement.Default, ct);
    }

    public Task ExecuteAsync(Func<CancellationToken, Task> operation, UAuthAtomicRequirement requirement, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(operation);

        return ExecuteAsync<object?>(
            async innerCt =>
            {
                await operation(innerCt);
                return null;
            },
            requirement,
            ct);
    }

    public async Task<TResult> ExecuteAsync<TResult>(Func<CancellationToken, Task<TResult>> operation, UAuthAtomicRequirement requirement, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(operation);
        ct.ThrowIfCancellationRequested();

        if (requirement is not (UAuthAtomicRequirement.Default or UAuthAtomicRequirement.Serializable))
        {
            throw new ArgumentOutOfRangeException(nameof(requirement));
        }

        if (_contextAccessor.Current is not null)
        {
            return await operation(ct);
        }

        await _coordinator.Gate.WaitAsync(ct);

        var context = new InMemoryAtomicContext();
        _contextAccessor.Current = context;

        try
        {
            return await operation(ct);
        }
        catch
        {
            context.Rollback();
            throw;
        }
        finally
        {
            _contextAccessor.Current = null;
            _coordinator.Gate.Release();
        }
    }
}
