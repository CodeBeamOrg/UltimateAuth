using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Events;

namespace CodeBeam.UltimateAuth.Server.Services;

public sealed class JwtLogoutService : IJwtLogoutService
{
    private readonly IRefreshTokenValidator _validator;
    private readonly IRefreshTokenStoreFactory _storeFactory;
    private readonly ISessionLineageValidator _lineageValidator;
    private readonly ISessionIssuer _sessionIssuer;
    private readonly IUserRuntimeStateProvider _users;
    private readonly IUAuthAtomicExecutor _atomicExecutor;
    private readonly IClock _clock;
    private readonly UAuthEventDispatcher? _events;

    public JwtLogoutService(
        IRefreshTokenValidator validator,
        IRefreshTokenStoreFactory storeFactory,
        ISessionLineageValidator lineageValidator,
        ISessionIssuer sessionIssuer,
        IUserRuntimeStateProvider users,
        IUAuthAtomicExecutor atomicExecutor,
        IClock clock)
    {
        _validator = validator;
        _storeFactory = storeFactory;
        _lineageValidator = lineageValidator;
        _sessionIssuer = sessionIssuer;
        _users = users;
        _atomicExecutor = atomicExecutor;
        _clock = clock;
    }

    internal JwtLogoutService(
        IRefreshTokenValidator validator,
        IRefreshTokenStoreFactory storeFactory,
        ISessionLineageValidator lineageValidator,
        ISessionIssuer sessionIssuer,
        IUserRuntimeStateProvider users,
        IUAuthAtomicExecutor atomicExecutor,
        IClock clock,
        UAuthEventDispatcher events)
        : this(validator, storeFactory, lineageValidator, sessionIssuer, users, atomicExecutor, clock)
    {
        _events = events;
    }

    public async Task<bool> LogoutAsync(AuthFlowContext flow, string refreshToken, CancellationToken ct = default)
    {
        if (flow.EffectiveMode is not (UAuthMode.PureJwt or UAuthMode.SemiHybrid))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(refreshToken))
            return false;

        var now = _clock.UtcNow;

        var validation = await _validator.ValidateAsync(
            new RefreshTokenValidationContext
            {
                Tenant = flow.Tenant,
                RefreshToken = refreshToken,
                Now = now,
                Device = flow.Device,
                DeviceMismatchBehavior =
                    flow.Options.Session.DeviceMismatchBehavior
            },
            ct);

        if (!validation.IsValid ||
            validation.Tenant != flow.Tenant ||
            validation.UserKey is not UserKey userKey ||
            validation.DeviceId is not DeviceId deviceId ||
            validation.RefreshChainId is not { } refreshChainId ||
            refreshChainId.Value == Guid.Empty)
        {
            return false;
        }

        if (flow.IsAuthenticated && flow.UserKey != userKey)
            return false;


        if (flow.EffectiveMode == UAuthMode.PureJwt)
        {
            if (validation.SessionId is not null || validation.SessionChainId is not null)
            {
                return false;
            }

            var completed = await _atomicExecutor.ExecuteAsync(
                async atomicCt =>
                {
                    // Serialize refresh family termination with token rotation using the same owner authentication fence.
                    var acquired =
                        await _users.TryAcquireAuthenticationFenceAsync(validation.Tenant, userKey, validation.OwnerSecurityVersion, atomicCt);

                    if (!acquired)
                        return false;

                    var store = _storeFactory.Create(validation.Tenant);

                    await store.ExecuteAsync(
                        innerCt => store.RevokeByRefreshChainAsync(refreshChainId, now, innerCt),
                        atomicCt);

                    return true;
                },
                ct);

            if (completed)
                await LogoutEventPublication.PublishAsync(_events, _clock, flow, userKey);

            return completed;
        }

        // SemiHybrid
        if (validation.SessionId is not AuthSessionId sessionId || validation.SessionChainId is not SessionChainId chainId)
        {
            return false;
        }

        if (flow.Session is { } currentSession && currentSession.SessionId != sessionId)
        {
            return false;
        }

        var lineage = await _lineageValidator.ValidateAsync(
            new SessionValidationContext
            {
                Tenant = flow.Tenant,
                SessionId = sessionId,
                Device = flow.Device,
                SessionOptions = flow.Options.Session,
                Now = now
            },
            SessionIdPurpose.MetadataOnly,
            ct);

        if (!lineage.IsValid ||
            lineage.Tenant != flow.Tenant ||
            lineage.UserKey != userKey ||
            lineage.SessionId != sessionId ||
            lineage.ChainId != chainId ||
            lineage.BoundDeviceId != deviceId)
        {
            return false;
        }

        var lineageLogoutCompleted = await _sessionIssuer.LogoutChainAsync(flow.Tenant, chainId, now, ct);
        if (lineageLogoutCompleted)
            await LogoutEventPublication.PublishAsync(_events, _clock, flow, userKey);

        return lineageLogoutCompleted;
    }
}
