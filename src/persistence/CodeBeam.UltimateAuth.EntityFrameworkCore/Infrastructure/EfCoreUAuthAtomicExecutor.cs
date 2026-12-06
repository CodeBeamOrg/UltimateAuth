using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using System.Data;

namespace CodeBeam.UltimateAuth.EntityFrameworkCore;

internal sealed class EfCoreUAuthAtomicExecutor<TDbContext> : IUAuthAtomicExecutor where TDbContext : DbContext
{
    private readonly TDbContext _db;

    public EfCoreUAuthAtomicExecutor(TDbContext db)
    {
        _db = db;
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

        if (_db.Database.CurrentTransaction is { } current)
        {
            if (requirement == UAuthAtomicRequirement.Serializable && current.GetDbTransaction().IsolationLevel != IsolationLevel.Serializable)
            {
                throw new InvalidOperationException("The existing transaction does not satisfy the required atomic isolation level.");
            }

            return await operation(ct);
        }

        var strategy = _db.Database.CreateExecutionStrategy();

        return await strategy.ExecuteAsync(async () =>
        {
            await using var transaction = requirement == UAuthAtomicRequirement.Serializable
                ? await _db.Database.BeginTransactionAsync(IsolationLevel.Serializable, ct)
                : await _db.Database.BeginTransactionAsync(ct);

            try
            {
                var result = await operation(ct);

                await _db.SaveChangesAsync(ct);
                await transaction.CommitAsync(ct);

                return result;
            }
            catch
            {
                try
                {
                    await transaction.RollbackAsync(CancellationToken.None);
                }
                finally
                {
                    _db.ChangeTracker.Clear();
                }

                throw;
            }
        });
    }
}
