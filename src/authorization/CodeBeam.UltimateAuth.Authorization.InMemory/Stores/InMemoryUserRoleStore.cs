using CodeBeam.UltimateAuth.Authorization.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.InMemory;

namespace CodeBeam.UltimateAuth.Authorization.InMemory;

internal sealed class InMemoryUserRoleStore : IUserRoleStore
{
    private readonly TenantKey _tenant;
    private readonly InMemoryAtomicContextAccessor _atomicContext;

    private readonly object _gate = new();

    private readonly Dictionary<UserKey, UserRole[]> _assignments = new();

    public InMemoryUserRoleStore(TenantExecutionContext tenant, InMemoryAtomicContextAccessor atomicContext)
    {
        _tenant = tenant.Tenant;
        _atomicContext = atomicContext;
    }

    public Task<IReadOnlyCollection<UserRole>> GetAssignmentsAsync(UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        lock (_gate)
        {
            IReadOnlyCollection<UserRole> result = _assignments.TryGetValue(userKey, out var assignments)
                ? assignments.ToArray()
                : Array.Empty<UserRole>();

            return Task.FromResult(result);
        }
    }

    public Task AssignAsync(UserKey userKey, RoleId roleId, DateTimeOffset assignedAt, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        lock (_gate)
        {
            _assignments.TryGetValue(userKey, out var current);

            if (current?.Any(x => x.RoleId == roleId) == true)
                throw new UAuthConflictException("role_already_assigned");

            var assignment = new UserRole
            {
                Tenant = _tenant,
                UserKey = userKey,
                RoleId = roleId,
                AssignedAt = assignedAt
            };

            UserRole[] updated =
            [
                .. (current ?? Array.Empty<UserRole>()),
                assignment
            ];

            ReplaceAssignments(userKey, current, updated);
        }

        return Task.CompletedTask;
    }

    public Task RemoveAsync(UserKey userKey, RoleId roleId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        lock (_gate)
        {
            if (!_assignments.TryGetValue(userKey, out var current))
                return Task.CompletedTask;

            var updated = current
                .Where(x => x.RoleId != roleId)
                .ToArray();

            if (updated.Length == current.Length)
                return Task.CompletedTask;

            ReplaceAssignments(userKey, current, updated.Length == 0 ? null : updated);
        }

        return Task.CompletedTask;
    }

    public Task RemoveAssignmentsByRoleAsync(RoleId roleId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        lock (_gate)
        {
            foreach (var pair in _assignments.ToArray())
            {
                var current = pair.Value;

                var updated = current
                    .Where(x => x.RoleId != roleId)
                    .ToArray();

                if (updated.Length == current.Length)
                    continue;

                ReplaceAssignments(pair.Key, current, updated.Length == 0 ? null : updated);
            }
        }

        return Task.CompletedTask;
    }

    public Task<int> CountAssignmentsAsync(RoleId roleId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        lock (_gate)
        {
            var count = _assignments.Values.Sum(x => x.Count(a => a.RoleId == roleId));
            return Task.FromResult(count);
        }
    }

    public Task RemoveAssignmentsByUserAsync(UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        lock (_gate)
        {
            if (!_assignments.TryGetValue(userKey, out var current))
                return Task.CompletedTask;

            ReplaceAssignments(userKey, current, null);
        }

        return Task.CompletedTask;
    }

    // Must be called while holding _gate.
    private void ReplaceAssignments(UserKey userKey, UserRole[]? previous, UserRole[]? updated)
    {
        if (updated is null)
        {
            _assignments.Remove(userKey);
        }
        else
        {
            _assignments[userKey] = updated;
        }

        _atomicContext.Current?.RegisterRollback(() =>
        {
            lock (_gate)
            {
                _assignments.TryGetValue(userKey, out var current);

                if (!ReferenceEquals(current, updated))
                {
                    throw new InvalidOperationException("User role assignment rollback failed because assignments changed concurrently.");
                }

                if (previous is null)
                {
                    _assignments.Remove(userKey);
                }
                else
                {
                    _assignments[userKey] = previous;
                }
            }
        });
    }
}
