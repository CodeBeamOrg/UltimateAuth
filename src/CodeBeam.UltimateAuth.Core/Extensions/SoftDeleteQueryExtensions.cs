using System.Linq.Expressions;
using CodeBeam.UltimateAuth.Core.Contracts;

namespace CodeBeam.UltimateAuth.Core.Extensions;

public static class SoftDeleteQueryExtensions
{
    public static IQueryable<TEntity> ApplySoftDeleteFilter<TEntity>(this IQueryable<TEntity> query, SoftDeleteFilter filter, Expression<Func<TEntity, DateTimeOffset?>> deletedAtSelector)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(deletedAtSelector);

        if (filter == SoftDeleteFilter.IncludeDeleted)
            return query;

        var nullValue = Expression.Constant(null, typeof(DateTimeOffset?));

        var body = filter switch
        {
            SoftDeleteFilter.ExcludeDeleted =>
                Expression.Equal(deletedAtSelector.Body, nullValue),

            SoftDeleteFilter.OnlyDeleted =>
                Expression.NotEqual(deletedAtSelector.Body, nullValue),

            _ => throw new ArgumentOutOfRangeException(nameof(filter))
        };

        var predicate = Expression.Lambda<Func<TEntity, bool>>(body, deletedAtSelector.Parameters);

        return query.Where(predicate);
    }

    public static IEnumerable<TEntity> ApplySoftDeleteFilter<TEntity>(this IEnumerable<TEntity> source, SoftDeleteFilter filter, Func<TEntity, DateTimeOffset?> deletedAtSelector)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(deletedAtSelector);

        return filter switch
        {
            SoftDeleteFilter.ExcludeDeleted =>
                source.Where(x => deletedAtSelector(x) is null),

            SoftDeleteFilter.IncludeDeleted =>
                source,

            SoftDeleteFilter.OnlyDeleted =>
                source.Where(x => deletedAtSelector(x) is not null),

            _ => throw new ArgumentOutOfRangeException(nameof(filter))
        };
    }
}
