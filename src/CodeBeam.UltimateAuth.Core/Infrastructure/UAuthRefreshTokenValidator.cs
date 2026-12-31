using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Core.Infrastructure;

public sealed class UAuthRefreshTokenValidator : IRefreshTokenValidator
{
    private readonly IRefreshTokenStoreFactory _storeFactory;
    private readonly ITokenHasher _hasher;

    public UAuthRefreshTokenValidator(IRefreshTokenStoreFactory storeFactory, ITokenHasher hasher)
    {
        _storeFactory = storeFactory;
        _hasher = hasher;
    }

    public async Task<RefreshTokenValidationResult> ValidateAsync(RefreshTokenValidationContext context, CancellationToken ct = default)
        => (await ValidateWithReasonAsync(context, ct)).Result;

    internal async Task<(RefreshTokenValidationResult Result, RefreshTokenRejectionReason Reason)> ValidateWithReasonAsync(
        RefreshTokenValidationContext context, CancellationToken ct)
    {
        var store = _storeFactory.Create(context.Tenant);

        var hash = _hasher.Hash(context.RefreshToken);

        var stored = await store.FindByHashAsync(hash, ct);

        if (stored is null)
            return (RefreshTokenValidationResult.NotFound(), RefreshTokenRejectionReason.Unspecified);

        if (stored.Tenant != context.Tenant)
            return (RefreshTokenValidationResult.Invalid(), RefreshTokenRejectionReason.TenantMismatch);

        if (stored.IsExpired(context.Now))
            return (RefreshTokenValidationResult.Expired(stored), RefreshTokenRejectionReason.Unspecified);

        if (context.ExpectedSessionId.HasValue && stored.SessionId != context.ExpectedSessionId.Value)
        {
            return (RefreshTokenValidationResult.Invalid(), RefreshTokenRejectionReason.SessionMismatch);
        }

        if (stored.DeviceId is DeviceId boundDeviceId &&
            context.Device.DeviceId != boundDeviceId &&
            context.DeviceMismatchBehavior != DeviceMismatchBehavior.Allow)
        {
            return (RefreshTokenValidationResult.Invalid(), RefreshTokenRejectionReason.DeviceMismatch);
        }

        if (stored.IsRevoked)
        {
            if (stored.ReplacedByTokenHash is not null)
                return (RefreshTokenValidationResult.Consumed(stored), RefreshTokenRejectionReason.Unspecified);

            return (RefreshTokenValidationResult.Invalid(), RefreshTokenRejectionReason.Revoked);
        }

        return (RefreshTokenValidationResult.Valid(stored, hash), RefreshTokenRejectionReason.Unspecified);
    }
}
