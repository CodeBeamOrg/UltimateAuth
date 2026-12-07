using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Users;

namespace CodeBeam.UltimateAuth.Authorization.Reference;

internal sealed class AuthorizationUserLifecycleIntegration : IUserLifecycleIntegration
{
    private readonly IUserRoleStoreFactory _userRoleStoreFactory;

    public AuthorizationUserLifecycleIntegration(IUserRoleStoreFactory userRoleStoreFactory)
    {
        _userRoleStoreFactory = userRoleStoreFactory;
    }

    public Task OnUserCreatedAsync(TenantKey tenant, UserKey userKey, object request, UAuthApplicationProfile applicationProfile, CancellationToken ct = default)
    {
        return Task.CompletedTask;
    }

    public Task OnUserDeletedAsync(TenantKey tenant, UserKey userKey, DeleteMode mode, CancellationToken ct = default)
    {
        return Task.CompletedTask;
    }

    public async Task OnUserPurgingAsync(TenantKey tenant, UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var store = _userRoleStoreFactory.Create(tenant);

        await store.RemoveAssignmentsByUserAsync(userKey, ct);
    }
}
