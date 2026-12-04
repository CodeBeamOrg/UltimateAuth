using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.Credentials.Reference;
using CodeBeam.UltimateAuth.InMemory;

namespace CodeBeam.UltimateAuth.Credentials.InMemory;

internal sealed class InMemoryPasswordCredentialStore : InMemoryTenantSoftDeleteStore<PasswordCredential, CredentialKey>, IPasswordCredentialStore
{
    protected override CredentialKey GetKey(PasswordCredential entity)
        => new(entity.Tenant, entity.Id);

    public InMemoryPasswordCredentialStore(TenantExecutionContext tenant, InMemoryAtomicContextAccessor atomicContext) : base(tenant, atomicContext)
    {
    }

    protected override void BeforeAdd(PasswordCredential entity)
    {
        base.BeforeAdd(entity);

        var exists = TenantValues()
            .Any(x =>
                x.Tenant == entity.Tenant &&
                x.UserKey == entity.UserKey &&
                !x.IsDeleted);

        if (exists)
            throw new UAuthConflictException("password_credential_exists");
    }

    protected override void BeforeSave(PasswordCredential entity, PasswordCredential current, long expectedVersion)
    {
        base.BeforeSave(entity, current, expectedVersion);

        if (entity.UserKey != current.UserKey)
            throw new UAuthConflictException("credential_owner_mismatch");

        if (entity.Security.RevokedAt != current.Security.RevokedAt)
        {
            throw new UAuthConflictException("invalid_revocation_transition");
        }
    }

    protected override void BeforeRestore(PasswordCredential entity)
    {
        base.BeforeRestore(entity);

        var exists = TenantValues().Any(x =>
            x.Id != entity.Id &&
            x.UserKey == entity.UserKey &&
            !x.IsDeleted);

        if (exists)
        {
            throw new UAuthConflictException("password_credential_exists");
        }
    }

    public Task<IReadOnlyCollection<PasswordCredential>> GetByUserAsync(UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var result = TenantValues()
            .Where(x => x.UserKey == userKey && !x.IsDeleted)
            .Select(x => x.Snapshot())
            .ToList()
            .AsReadOnly();

        return Task.FromResult<IReadOnlyCollection<PasswordCredential>>(result);
    }

    public Task RevokeAsync(CredentialKey key, DateTimeOffset revokedAt, long expectedVersion, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        UpdateCore(key, expectedVersion,
            current =>
            {
                if (current.IsRevoked)
                    return null;

                return current.Revoke(revokedAt);
            });

        return Task.CompletedTask;
    }

    public async Task DeleteByUserAsync(UserKey userKey, DeleteMode mode, DateTimeOffset now, CancellationToken ct = default)
    {
        var credentials = TenantValues()
            .Where(c => c.UserKey == userKey)
            .ToList();

        foreach (var credential in credentials)
        {
            await DeleteAsync(GetKey(credential), credential.Version, mode, now, ct);
        }
    }
}
