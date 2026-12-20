using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Server.Contracts;

namespace CodeBeam.UltimateAuth.Server.Abstractions;

public interface IUAuthJwtValidator
{
    Task<ValidatedJwtIdentity?> ValidateAsync(string token, TenantKey expectedTenant, CancellationToken ct = default);

    /// <summary>
    /// Validates an access JWT exclusively as a refresh continuity proof.
    /// The result must never be used to authenticate a request.
    /// </summary>
    Task<ValidatedJwtIdentity?> ValidateForRefreshContinuityAsync(string token, TenantKey expectedTenant, CancellationToken ct = default)
        => ValidateAsync(token, expectedTenant, ct);
}
