using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Core.Abstractions;

/// <summary>
/// Supports permanent removal of user-owned entities as part of an authorized account purge.
/// </summary>
/// <remarks>
/// This operation includes both active and soft-deleted entities.
/// The owning account's purge eligibility must be validated by the lifecycle orchestrator.
/// </remarks>
public interface IUserOwnedPurgeStore
{
    Task PurgeByUserAsync(UserKey userKey, CancellationToken ct = default);
}
