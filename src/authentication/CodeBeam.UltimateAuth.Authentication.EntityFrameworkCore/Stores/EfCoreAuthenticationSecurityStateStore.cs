using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Security;
using Microsoft.EntityFrameworkCore;
using System.Data.Common;

namespace CodeBeam.UltimateAuth.Authentication.EntityFrameworkCore;

internal sealed class EfCoreAuthenticationSecurityStateStore<TDbContext> : IAuthenticationSecurityStateStore where TDbContext : DbContext
{
    private readonly TDbContext _db;
    private readonly TenantKey _tenant;

    public EfCoreAuthenticationSecurityStateStore(TDbContext db, TenantExecutionContext tenant)
    {
        _db = db;
        _tenant = tenant.Tenant;
    }

    private DbSet<AuthenticationSecurityStateProjection> DbSet => _db.Set<AuthenticationSecurityStateProjection>();

    public async Task<AuthenticationSecurityState?> GetAsync(UserKey userKey, AuthenticationSecurityScope scope, CredentialType? credentialType, CancellationToken ct = default)
    {
        var entity = await DbSet
            .AsNoTracking()
            .SingleOrDefaultAsync(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.Scope == scope &&
                x.CredentialType == credentialType,
                ct);

        return entity is null
            ? null
            : AuthenticationSecurityStateMapper.ToDomain(entity);
    }

    public async Task AddAsync(AuthenticationSecurityState state, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (state.Tenant != _tenant)
            throw new InvalidOperationException("Tenant mismatch.");

        var exists = await DbSet.AnyAsync(x =>
            x.Tenant == _tenant &&
            x.UserKey == state.UserKey &&
            x.Scope == state.Scope &&
            x.CredentialType == state.CredentialType,
            ct);

        if (exists)
            throw new UAuthConflictException("security_state_already_exists");

        var entity = AuthenticationSecurityStateMapper.ToProjection(state);

        DbSet.Add(entity);

        try
        {
            await _db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException ex) when (IsSecurityStateUniqueViolation(ex))
        {
            DetachEntries(ex);
            throw new UAuthConflictException("security_state_already_exists");
        }
    }

    public async Task UpdateAsync(AuthenticationSecurityState state, long expectedVersion, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (state.Tenant != _tenant)
            throw new InvalidOperationException("Tenant mismatch.");

        var entity = await DbSet
            .SingleOrDefaultAsync(x =>
                x.Tenant == _tenant &&
                x.Id == state.Id,
                ct);

        if (entity is null)
            throw new UAuthNotFoundException("security_state_not_found");

        if (entity.SecurityVersion != expectedVersion)
            throw new UAuthConflictException("security_state_version_conflict");

        AuthenticationSecurityStateMapper.UpdateProjection(state, entity);

        try
        {
            await _db.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException ex)
        {
            DetachEntries(ex);

            throw new UAuthConflictException("security_state_version_conflict");
        }
    }

    public async Task DeleteAsync(UserKey userKey, AuthenticationSecurityScope scope, CredentialType? credentialType, CancellationToken ct = default)
    {
        var entity = await DbSet
            .SingleOrDefaultAsync(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.Scope == scope &&
                x.CredentialType == credentialType,
                ct);

        if (entity is null)
            return;

        DbSet.Remove(entity);

        await _db.SaveChangesAsync(ct);
    }

    public Task PurgeByUserAsync(UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        return DbSet
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey)
            .ExecuteDeleteAsync(ct);
    }

    private static void DetachEntries(DbUpdateException exception)
    {
        foreach (var entry in exception.Entries)
        {
            entry.State = EntityState.Detached;
        }
    }

    private static bool IsSecurityStateUniqueViolation(DbUpdateException exception)
    {
        if (exception.Entries.Count != 1 || exception.Entries[0].Entity is not AuthenticationSecurityStateProjection)
        {
            return false;
        }

        for (Exception? current = exception.InnerException;
             current is not null;
             current = current.InnerException)
        {
            if (current is DbException dbException &&
                dbException.SqlState == "23505")
            {
                return true;
            }
        }

        return false;
    }
}
