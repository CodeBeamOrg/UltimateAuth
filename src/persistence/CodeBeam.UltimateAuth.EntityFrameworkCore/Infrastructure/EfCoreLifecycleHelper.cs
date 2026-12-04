using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Errors;
using Microsoft.EntityFrameworkCore;

namespace CodeBeam.UltimateAuth.EntityFrameworkCore;

public static class EfCoreLifecycleHelper
{
    public static void EnsureCanAdd<TEntity>(TEntity entity) where TEntity : ISoftDeletable<TEntity>
    {
        if (entity.IsDeleted)
            throw new UAuthConflictException("cannot_add_deleted_entity");
    }

    public static void EnsureCanSave(DateTimeOffset? currentDeletedAt, DateTimeOffset? nextDeletedAt)
    {
        if (currentDeletedAt is not null)
            throw new UAuthConflictException("cannot_update_deleted_entity");

        if (currentDeletedAt != nextDeletedAt)
            throw new UAuthConflictException("invalid_lifecycle_transition");
    }

    public static void EnsureVersion(long currentVersion, long expectedVersion)
    {
        if (currentVersion != expectedVersion)
            throw new UAuthConcurrencyException("entity_concurrency_conflict");
    }

    public static void EnsureCanPurge(DateTimeOffset? deletedAt, DateTimeOffset deletedBeforeOrAt)
    {
        if (deletedAt is null)
            throw new UAuthConflictException("entity_not_deleted");

        if (deletedAt.Value > deletedBeforeOrAt)
            throw new UAuthConflictException("purge_minimum_deletion_age_not_met");
    }

    public static async Task SaveChangesAsync(DbContext db, CancellationToken ct = default)
    {
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            throw new UAuthConcurrencyException("entity_concurrency_conflict");
        }
    }
}
