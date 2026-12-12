using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Users.Contracts;

namespace CodeBeam.UltimateAuth.Users.Reference;

public interface IUserLifecycleStore : IVersionedStore<UserLifecycle, UserLifecycleKey>, ISoftDeleteStore<UserLifecycle, UserLifecycleKey>
{
    Task<PagedResult<UserLifecycle>> QueryAsync(UserLifecycleQuery query, CancellationToken ct = default);
    Task<bool> TryAcquireAuthenticationFenceAsync(UserLifecycleKey key, long expectedSecurityVersion, CancellationToken ct = default);
}
