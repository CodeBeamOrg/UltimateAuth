using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Core.Extensions;

public static class UserRuntimeStateProviderExtensions
{
    public static async Task<UserRuntimeRecord> EnsureAvailableAsync(this IUserRuntimeStateProvider provider, TenantKey tenant, UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var state = await provider.GetAsync(tenant, userKey, ct);

        if (state is null || !state.Exists)
        {
            throw new UAuthNotFoundException("user_not_found");
        }

        if (state.IsDeleted)
        {
            throw new UAuthConflictException("user_deleted");
        }

        return state;
    }

    public static async Task<bool> CanAuthenticateAsync(this IUserRuntimeStateProvider provider, TenantKey tenant, UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var state = await provider.GetAsync(tenant, userKey, ct);

        return state is
        {
            Exists: true,
            IsDeleted: false,
            CanAuthenticate: true
        };
    }

    public static async Task<bool> IsAuthenticationStateCurrentAsync(
            this IUserRuntimeStateProvider provider,
            TenantKey tenant,
            UserKey userKey,
            long expectedSecurityVersion,
            CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var state = await provider.GetAsync(tenant, userKey, ct);

        return state is
        {
            Exists: true,
            IsDeleted: false,
            CanAuthenticate: true
        }
        && state.SecurityVersion == expectedSecurityVersion;
    }
}
