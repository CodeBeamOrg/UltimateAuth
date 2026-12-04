using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.Credentials.Reference;
using CodeBeam.UltimateAuth.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace CodeBeam.UltimateAuth.Credentials.EntityFrameworkCore;

internal sealed class EfCorePasswordCredentialStore<TDbContext> : IPasswordCredentialStore where TDbContext : DbContext
{
    private readonly TDbContext _db;
    private readonly TenantKey _tenant;

    public EfCorePasswordCredentialStore(TDbContext db, TenantExecutionContext tenant)
    {
        _db = db;
        _tenant = tenant.Tenant;
    }

    private DbSet<PasswordCredentialProjection> DbSet => _db.Set<PasswordCredentialProjection>();

    public async Task<bool> ExistsAsync(CredentialKey key, CancellationToken ct = default)
    {
        if (key.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        return await DbSet
            .AnyAsync(x =>
                x.Id == key.Id &&
                x.Tenant == _tenant,
                ct);
    }

    public async Task AddAsync(PasswordCredential credential, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (credential.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        if (credential.Version != 0)
            throw new InvalidOperationException("New credential must have version 0.");

        EfCoreLifecycleHelper.EnsureCanAdd(credential);

        await EnsureCredentialAvailableAsync(credential.UserKey, credential.Id, ct);

        DbSet.Add(credential.ToProjection());

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task<PasswordCredential?> GetAsync(CredentialKey key, CancellationToken ct = default)
    {
        if (key.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        var entity = await DbSet
            .AsNoTracking()
            .SingleOrDefaultAsync(
                x => x.Id == key.Id &&
                     x.Tenant == _tenant,
                ct);

        return entity?.ToDomain();
    }

    public async Task SaveAsync(PasswordCredential credential, long expectedVersion, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (credential.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        var key = new CredentialKey(credential.Tenant, credential.Id);

        var entity = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        EfCoreLifecycleHelper.EnsureCanSave(entity.DeletedAt, credential.DeletedAt);

        if (entity.UserKey != credential.UserKey)
            throw new UAuthConflictException("credential_owner_mismatch");

        if (entity.RevokedAt != credential.Security.RevokedAt)
            throw new UAuthConflictException("invalid_revocation_transition");

        credential.UpdateProjection(entity);

        entity.Version = checked(expectedVersion + 1);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task RevokeAsync(CredentialKey key, DateTimeOffset revokedAt, long expectedVersion, CancellationToken ct = default)
    {
        var entity = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        if (entity.RevokedAt is not null)
            return;

        var domain = entity.ToDomain();

        domain.Revoke(revokedAt);

        entity.RevokedAt = domain.Security.RevokedAt;
        entity.SecurityStamp = domain.Security.SecurityStamp;
        entity.UpdatedAt = domain.UpdatedAt;
        entity.Version = checked(expectedVersion + 1);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task DeleteAsync(CredentialKey key, long expectedVersion, DateTimeOffset now, CancellationToken ct = default)
    {
        var entity = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        if (entity.DeletedAt is not null)
            return;

        var domain = entity.ToDomain();

        domain.MarkDeleted(now);

        entity.DeletedAt = domain.DeletedAt;
        entity.UpdatedAt = domain.UpdatedAt;
        entity.Version = checked(expectedVersion + 1);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task RestoreAsync(CredentialKey key, long expectedVersion, DateTimeOffset now, CancellationToken ct = default)
    {
        var entity = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        if (entity.DeletedAt is null)
            return;

        await EnsureCredentialAvailableAsync(entity.UserKey, entity.Id, ct);

        var domain = entity.ToDomain();

        domain.Restore(now);

        entity.DeletedAt = domain.DeletedAt;
        entity.UpdatedAt = domain.UpdatedAt;
        entity.Version = checked(expectedVersion + 1);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task PurgeAsync(CredentialKey key, long expectedVersion, DateTimeOffset deletedBeforeOrAt, CancellationToken ct = default)
    {
        var entity = await GetRequiredProjectionAsync(key, expectedVersion, ct);

        EfCoreLifecycleHelper.EnsureCanPurge(entity.DeletedAt, deletedBeforeOrAt);

        DbSet.Remove(entity);

        await EfCoreLifecycleHelper.SaveChangesAsync(_db, ct);
    }

    public async Task<IReadOnlyCollection<PasswordCredential>> GetByUserAsync(UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var entities = await DbSet
            .AsNoTracking()
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.DeletedAt == null)
            .ToListAsync(ct);

        return entities
            .Select(x => x.ToDomain())
            .ToList()
            .AsReadOnly();
    }

    public async Task DeleteByUserAsync(UserKey userKey, DeleteMode mode, DateTimeOffset now, CancellationToken ct = default)
    {
        if (mode == DeleteMode.Hard)
        {
            await DbSet
                .Where(x =>
                    x.Tenant == _tenant &&
                    x.UserKey == userKey)
                .ExecuteDeleteAsync(ct);

            return;
        }

        await DbSet
            .Where(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.DeletedAt == null)
            .ExecuteUpdateAsync(x =>
                x
                    .SetProperty(c => c.DeletedAt, now)
                    .SetProperty(c => c.Version, c => c.Version + 1),
                ct);
    }

    private async Task<PasswordCredentialProjection> GetRequiredProjectionAsync(CredentialKey key, long expectedVersion, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        if (key.Tenant != _tenant)
            throw new UAuthConflictException("tenant_mismatch");

        var entity = await DbSet
            .SingleOrDefaultAsync(x =>
                x.Id == key.Id &&
                x.Tenant == _tenant,
                ct);

        if (entity is null)
            throw new UAuthNotFoundException("credential_not_found");

        EfCoreLifecycleHelper.EnsureVersion(entity.Version, expectedVersion);

        return entity;
    }

    private async Task EnsureCredentialAvailableAsync(UserKey userKey, Guid credentialId, CancellationToken ct)
    {
        var exists = await DbSet
            .AsNoTracking()
            .AnyAsync(x =>
                x.Tenant == _tenant &&
                x.UserKey == userKey &&
                x.Id != credentialId &&
                x.DeletedAt == null,
                ct);

        if (exists)
            throw new UAuthConflictException("password_credential_exists");
    }
}
