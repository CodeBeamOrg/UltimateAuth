using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Contracts;

namespace CodeBeam.UltimateAuth.Users.Reference;

internal sealed class UserRuntimeStateProvider : IUserRuntimeStateProvider
{
    private readonly IUserLifecycleStoreFactory _lifecycleStoreFactory;

    public UserRuntimeStateProvider(IUserLifecycleStoreFactory lifecycleStoreFactory)
    {
        _lifecycleStoreFactory = lifecycleStoreFactory;
    }

    public async Task<UserRuntimeRecord?> GetAsync(TenantKey tenant, UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var lifecycleStore = _lifecycleStoreFactory.Create(tenant);
        var lifecycle = await lifecycleStore.GetAsync(new UserLifecycleKey(tenant, userKey), ct);

        if (lifecycle is null)
            return null;

        return new UserRuntimeRecord
        {
            UserKey = lifecycle.UserKey,

            Exists = true,
            IsDeleted = lifecycle.IsDeleted,

            IsActive = !lifecycle.IsDeleted && lifecycle.Status == UserStatus.Active,

            CanAuthenticate =
                !lifecycle.IsDeleted &&
                lifecycle.Status is (
                    UserStatus.Active or
                    UserStatus.SelfSuspended or
                    UserStatus.Suspended),

            SecurityVersion = lifecycle.SecurityVersion
        };
    }

    public Task<bool> TryAcquireAuthenticationFenceAsync(TenantKey tenant, UserKey userKey, long expectedSecurityVersion, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var store = _lifecycleStoreFactory.Create(tenant);

        return store.TryAcquireAuthenticationFenceAsync(new UserLifecycleKey(tenant, userKey), expectedSecurityVersion, ct);
    }
}
