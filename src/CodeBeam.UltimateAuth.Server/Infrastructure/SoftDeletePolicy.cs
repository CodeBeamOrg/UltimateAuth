using CodeBeam.UltimateAuth.Core.Errors;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

public static class SoftDeletePolicy
{
    public static void EnsureRestorable(DateTimeOffset? deletedAt)
    {
        if (deletedAt is null)
        {
            throw new UAuthConflictException("entity_not_deleted");
        }
    }

    public static DateTimeOffset GetPurgeCutoff(DateTimeOffset? deletedAt, DateTimeOffset now, TimeSpan minimumPurgeAge)
    {
        if (minimumPurgeAge < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(minimumPurgeAge));
        }

        if (deletedAt is null)
        {
            throw new UAuthConflictException("entity_not_deleted");
        }

        if (deletedAt.Value > now || now - deletedAt.Value < minimumPurgeAge)
        {
            throw new UAuthConflictException("purge_retention_period_not_elapsed");
        }

        return minimumPurgeAge > now - DateTimeOffset.MinValue
            ? DateTimeOffset.MinValue
            : now.Subtract(minimumPurgeAge);
    }
}
