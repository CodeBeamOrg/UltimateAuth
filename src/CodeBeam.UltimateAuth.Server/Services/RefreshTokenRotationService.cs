using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Infrastructure;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Events;
using CodeBeam.UltimateAuth.Server.Flows;
using CodeBeam.UltimateAuth.Users;
using CodeBeam.UltimateAuth.Users.Contracts;

namespace CodeBeam.UltimateAuth.Server.Services;

internal sealed class RefreshTokenRotationService : IRefreshTokenRotationService
{
    private readonly IRefreshTokenValidator _validator;
    private readonly IRefreshTokenStoreFactory _storeFactory;
    private readonly ITokenIssuer _tokenIssuer;
    private readonly IUserClaimsProvider _claimsProvider;
    private readonly IPrimaryUserIdentifierProvider _primaryIdentifiers;
    private readonly IUserProfileSnapshotProvider _userProfiles;
    private readonly ISessionLineageValidator _lineageValidator;
    private readonly ISessionTouchService _sessionTouch;
    private readonly IUserRuntimeStateProvider _users;
    private readonly IUAuthAtomicExecutor _atomicExecutor;
    private readonly ISessionStoreFactory _sessionStoreFactory;
    private readonly UAuthEventDispatcher _events;
    private readonly IClock _clock;


    public RefreshTokenRotationService(IRefreshTokenValidator validator, IRefreshTokenStoreFactory storeFactory, ITokenIssuer tokenIssuer, IUserClaimsProvider claimsProvider, IPrimaryUserIdentifierProvider primaryIdentifiers, IUserProfileSnapshotProvider userProfiles, ISessionLineageValidator lineageValidator, ISessionTouchService sessionTouch, IUserRuntimeStateProvider users, IUAuthAtomicExecutor atomicExecutor, ISessionStoreFactory sessionStoreFactory, UAuthEventDispatcher events, IClock clock)
    {
        _validator = validator;
        _storeFactory = storeFactory;
        _tokenIssuer = tokenIssuer;
        _claimsProvider = claimsProvider;
        _primaryIdentifiers = primaryIdentifiers;
        _userProfiles = userProfiles;
        _lineageValidator = lineageValidator;
        _sessionTouch = sessionTouch;
        _users = users;
        _atomicExecutor = atomicExecutor;
        _sessionStoreFactory = sessionStoreFactory;
        _events = events;
        _clock = clock;
    }

    public async Task<RefreshTokenRotationExecution> RotateAsync(AuthFlowContext flow, RefreshTokenRotationContext context, CancellationToken ct = default)
    {
        var outcome = await RotateWithOutcomeAsync(flow, context, ct);
        if (outcome.Disposition == RefreshRotationDisposition.ReuseDetected &&
            outcome.Reuse is { Tenant: TenantKey tenant } reuse &&
            tenant == flow.Tenant && AuthEventArguments.IsResourceTenant(tenant) &&
            (reuse.SubjectUserKey is null || AuthEventArguments.IsSubject(reuse.SubjectUserKey.Value)) &&
            Enum.IsDefined(reuse.Mode) &&
            _events.HasObservers<RefreshTokenReuseDetectedContext>())
        {
            RefreshTokenReplayMitigation? mitigation = reuse.Mitigation switch
            {
                RefreshReplayMitigation.NoTarget => RefreshTokenReplayMitigation.NoTarget,
                RefreshReplayMitigation.SessionLineageCommandCompleted => RefreshTokenReplayMitigation.SessionLineageCommandCompleted,
                RefreshReplayMitigation.SessionCommandCompleted => RefreshTokenReplayMitigation.SessionCommandCompleted,
                RefreshReplayMitigation.RefreshFamilyCommandCompleted => RefreshTokenReplayMitigation.RefreshFamilyCommandCompleted,
                _ => null
            };

            if (mitigation is { } reported)
            {
                var metadata = new AuthEventMetadata(Guid.NewGuid(), _clock.UtcNow);
                await _events.DispatchAsync(new RefreshTokenReuseDetectedContext(
                    metadata, tenant, reuse.SubjectUserKey, reuse.Mode, reported));
            }
        }

        return outcome.Execution;
    }

    internal async Task<RefreshRotationOutcome> RotateWithOutcomeAsync(AuthFlowContext flow, RefreshTokenRotationContext context, CancellationToken ct = default)
    {
        if (flow.EffectiveMode == UAuthMode.PureOpaque || !flow.Options.Token.IssueRefreshToken)
            return RefreshRotationOutcome.Rejected(RefreshRotationDisposition.Unsupported);

        var validationContext = new RefreshTokenValidationContext
        {
            Tenant = flow.Tenant,
            RefreshToken = context.RefreshToken,
            Now = context.Now,
            Device = context.Device,
            ExpectedSessionId = context.ExpectedSessionId,
            DeviceMismatchBehavior = flow.Options.Session.DeviceMismatchBehavior
        };

        // Custom validators keep their existing interface and may report only the coarse state.
        var (validation, validationReason) = _validator is UAuthRefreshTokenValidator builtIn
            ? await builtIn.ValidateWithReasonAsync(validationContext, ct)
            : (await _validator.ValidateAsync(validationContext, ct), RefreshTokenRejectionReason.Unspecified);

        if (!MatchesExpectedIdentity(flow, context, validation))
            return RefreshRotationOutcome.Rejected(RefreshRotationDisposition.IdentityMismatch);

        if (validation.State == RefreshTokenValidationState.Consumed)
        {
            var window = flow.Options.Token.RefreshTokenConcurrentRequestWindow;
            if (IsLikelyConcurrentRequest(validation, context.Now, window))
                return RefreshRotationOutcome.Rejected(RefreshRotationDisposition.WithinConcurrencyWindow);

            var mitigation = await HandleReplayAsync(validation, context.Now, ct);
            // Only same-tenant validation may contribute subject data to an observation.
            var sameTenant = validation.Tenant == flow.Tenant;
            return RefreshRotationOutcome.DetectedReuse(new RefreshReuseObservation(
                sameTenant ? validation.Tenant : null,
                sameTenant ? validation.UserKey : null,
                flow.EffectiveMode,
                mitigation));
        }

        if (!validation.IsValid)
        {
            var rejection = validation.State switch
            {
                RefreshTokenValidationState.NotFound => RefreshRotationDisposition.NotFound,
                RefreshTokenValidationState.Expired => RefreshRotationDisposition.Expired,
                _ => RefreshRotationDisposition.InvalidCredential
            };
            return RefreshRotationOutcome.Rejected(rejection, validationReason);
        }

        if (validation.UserKey is not UserKey userKey || string.IsNullOrWhiteSpace(validation.TokenHash))
            return RefreshRotationOutcome.Rejected(RefreshRotationDisposition.InvalidMetadata);

        if (validation.Tenant != flow.Tenant)
            return RefreshRotationOutcome.Rejected(RefreshRotationDisposition.TenantMismatch);

        if (validation.RefreshChainId is not { } refreshChainId || refreshChainId.Value == Guid.Empty)
            return RefreshRotationOutcome.Rejected(RefreshRotationDisposition.InvalidMetadata);

        if (flow.EffectiveMode == UAuthMode.SemiHybrid)
        {
            if (validation.SessionId is null ||
                validation.SessionChainId is null ||
                validation.UserKey is null ||
                validation.DeviceId is null)
            {
                return RefreshRotationOutcome.Rejected(RefreshRotationDisposition.InvalidMetadata);
            }
        }
        else if (!await ValidateModeBindingAsync(flow, context, validation, ct))
        {
            return RefreshRotationOutcome.Rejected(RefreshRotationDisposition.BindingRejected);
        }

        var owner = await _users.GetAsync(validation.Tenant, userKey, ct);

        if (owner is not { Exists: true, IsDeleted: false, CanAuthenticate: true })
            return RefreshRotationOutcome.Rejected(RefreshRotationDisposition.OwnerUnavailable);

        if (owner.SecurityVersion != validation.OwnerSecurityVersion)
            return RefreshRotationOutcome.Rejected(RefreshRotationDisposition.SecurityVersionMismatch);

        var expectedSecurityVersion = owner.SecurityVersion;

        var store = _storeFactory.Create(validation.Tenant);

        var claims = await _claimsProvider.GetClaimsAsync(validation.Tenant, userKey, ct);

        var identifiers = await _primaryIdentifiers.GetAsync(validation.Tenant, userKey, ct);

        var profile = await _userProfiles.GetAsync(validation.Tenant, userKey, ProfileKey.Default, ct);

        var tokenContext = new TokenIssuanceContext
        {
            Tenant = validation.Tenant,
            UserKey = userKey,
            SessionId = validation.SessionId,
            SessionChainId = validation.SessionChainId,
            RefreshChainId = validation.RefreshChainId,
            DeviceId = validation.DeviceId,
            Claims = claims,

            PrimaryUserName = identifiers?.UserName,
            DisplayName = profile?.DisplayName,
            TimeZone = profile?.TimeZone,
            AuthenticatedAt = validation.AuthenticatedAt,
            OwnerSecurityVersion = validation.OwnerSecurityVersion
        };

        // Generate a replacement candidate without persisting it.
        var refreshToken = await _tokenIssuer.IssueRefreshTokenAsync(flow, tokenContext, RefreshTokenPersistence.DoNotPersist, ct);

        if (refreshToken is null)
            return RefreshRotationOutcome.Rejected(RefreshRotationDisposition.ReplacementUnavailable);

        var accessToken = await _tokenIssuer.IssueAccessTokenAsync(flow, tokenContext, ct);

        if (flow.EffectiveMode is UAuthMode.PureJwt or UAuthMode.SemiHybrid)
        {
            if (accessToken.Format != TokenFormat.Jwt)
            {
                throw new InvalidOperationException("JWT authentication modes must issue JWT access tokens.");
            }
        }

        RefreshRotationDisposition disposition;

        try
        {
            disposition = await _atomicExecutor.ExecuteAsync(
                async atomicCt =>
                {
                    var acquired = await _users.TryAcquireAuthenticationFenceAsync(validation.Tenant, userKey, validation.OwnerSecurityVersion, atomicCt);

                    if (!acquired)
                        return RefreshRotationDisposition.AuthenticationFenceRejected;

                    if (flow.EffectiveMode == UAuthMode.SemiHybrid && !await ValidateModeBindingAsync(flow, context, validation, atomicCt))
                        throw new RotationRejectedException(RefreshRotationDisposition.BindingRejected);

                    if (flow.EffectiveMode == UAuthMode.Hybrid && !await TouchHybridSessionAsync(flow, context, atomicCt))
                        throw new RotationRejectedException(RefreshRotationDisposition.BindingRejected);

                    async Task<bool> ConsumeAndReplaceAsync(CancellationToken rotationCt)
                    {
                        return await store.ExecuteAsync(
                            async transactionCt =>
                            {
                                var consumedOld = await store.TryConsumeAsync(validation.TokenHash, context.Now, refreshToken.TokenHash, transactionCt);

                                if (!consumedOld)
                                    return false;

                                var replacement = RefreshToken.Create(
                                    tokenId: TokenId.New(),
                                    tokenHash: refreshToken.TokenHash,
                                    tenant: validation.Tenant,
                                    userKey: userKey,
                                    sessionId: validation.SessionId,
                                    sessionChainId: validation.SessionChainId,
                                    createdAt: context.Now,
                                    authenticatedAt: validation.AuthenticatedAt,
                                    expiresAt: refreshToken.ExpiresAt,
                                    refreshChainId: validation.RefreshChainId,
                                    deviceId: validation.DeviceId)
                                    with
                                {
                                    OwnerSecurityVersion = validation.OwnerSecurityVersion
                                };

                                await store.StoreAsync(replacement, transactionCt);

                                return true;
                            },
                            rotationCt);
                    }

                    if (flow.EffectiveMode == UAuthMode.PureJwt)
                    {
                        return await ConsumeAndReplaceAsync(atomicCt)
                            ? RefreshRotationDisposition.Rotated
                            : RefreshRotationDisposition.ConsumptionRejected;
                    }

                    if (validation.SessionId is not AuthSessionId sessionId ||
                        validation.SessionChainId is not SessionChainId chainId)
                    {
                        return RefreshRotationDisposition.InvalidMetadata;
                    }

                    var sessionStore = _sessionStoreFactory.Create(validation.Tenant);

                    var sessionRotation = await sessionStore.ExecuteAsync(
                        async sessionCt =>
                        {
                            var lineageAcquired = await sessionStore.TryAcquireLineageFenceAsync(userKey, sessionId, chainId, context.Now, sessionCt);

                            if (!lineageAcquired)
                                throw new RotationRejectedException(RefreshRotationDisposition.LineageFenceRejected);

                            if (!await ConsumeAndReplaceAsync(sessionCt))
                                throw new RotationRejectedException(RefreshRotationDisposition.ConsumptionRejected);

                            return true;
                        },
                        atomicCt);

                    return sessionRotation ? RefreshRotationDisposition.Rotated : RefreshRotationDisposition.ConsumptionRejected;
                },
                ct);
        }
        catch (RotationRejectedException rejection)
        {
            return RefreshRotationOutcome.Rejected(rejection.Disposition);
        }

        if (disposition != RefreshRotationDisposition.Rotated)
            return RefreshRotationOutcome.Rejected(disposition);

        return RefreshRotationOutcome.Rotated(new RefreshTokenRotationExecution
        {
            Tenant = validation.Tenant,
            UserKey = userKey,
            SessionId = validation.SessionId,
            SessionChainId = validation.SessionChainId,

            Result = RefreshTokenRotationResult.Success(
                accessToken,
                new RefreshTokenInfo
                {
                    Token = refreshToken.Token,
                    ExpiresAt = refreshToken.ExpiresAt
                })
        });
    }

    private async Task<RefreshReplayMitigation> HandleReplayAsync(RefreshTokenValidationResult validation, DateTimeOffset now, CancellationToken ct)
    {
        var store = _storeFactory.Create(validation.Tenant);

        // Only report a command that returned in the final successful store execution.
        // Exceptions and cancellation leave this method without an outcome.
        var mitigation = RefreshReplayMitigation.NoTarget;
        await store.ExecuteAsync(
            async transactionCt =>
            {
                mitigation = RefreshReplayMitigation.NoTarget;
                if (validation.SessionChainId is SessionChainId sessionChainId)
                {
                    await store.RevokeBySessionChainAsync(sessionChainId, now, transactionCt);
                    mitigation = RefreshReplayMitigation.SessionLineageCommandCompleted;
                    return;
                }

                if (validation.SessionId is AuthSessionId sessionId)
                {
                    await store.RevokeBySessionAsync(sessionId, now, transactionCt);
                    mitigation = RefreshReplayMitigation.SessionCommandCompleted;
                    return;
                }

                if (validation.RefreshChainId is { } refreshChainId && refreshChainId.Value != Guid.Empty)
                {
                    await store.RevokeByRefreshChainAsync(refreshChainId, now, transactionCt);
                    mitigation = RefreshReplayMitigation.RefreshFamilyCommandCompleted;
                }
            },
            ct);
        return mitigation;
    }

    private async Task<bool> ValidateModeBindingAsync(AuthFlowContext flow, RefreshTokenRotationContext context, RefreshTokenValidationResult validation, CancellationToken ct)
    {
        switch (flow.EffectiveMode)
        {
            case UAuthMode.PureJwt:
                return validation.SessionId is null &&
                       validation.SessionChainId is null &&
                       validation.DeviceId is not null;

            case UAuthMode.Hybrid:
                return context.SessionValidation is { IsValid: true } session &&
                       validation.SessionId is not null &&
                       validation.SessionChainId is not null &&
                       context.ExpectedSessionId == validation.SessionId &&
                       session.SessionId == validation.SessionId &&
                       session.ChainId == validation.SessionChainId &&
                       session.Tenant == validation.Tenant &&
                       session.UserKey == validation.UserKey;

            case UAuthMode.SemiHybrid:
                if (validation.SessionId is not AuthSessionId sessionId ||
                    validation.SessionChainId is not SessionChainId chainId ||
                    validation.UserKey is not UserKey userKey ||
                    validation.DeviceId is not DeviceId deviceId)
                {
                    return false;
                }

                var lineage = await _lineageValidator.ValidateAsync(
                    new SessionValidationContext
                    {
                        Tenant = flow.Tenant,
                        SessionId = sessionId,
                        Now = context.Now,
                        Device = context.Device,
                        SessionOptions = flow.Options.Session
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

                var policy = new SessionTouchPolicy
                {
                    TouchInterval = flow.Options.Session.TouchInterval,
                    Lifetime = flow.Options.Token.SessionIdLifetime,
                    SlidingExpiration = flow.Options.Session.SlidingExpiration,
                    IdleTimeout = flow.Options.Session.IdleTimeout
                };

                var refresh = await _sessionTouch.RefreshAsync(lineage, policy, SessionTouchMode.IfNeeded, context.Now, ct);

                return refresh.IsSuccess && refresh.SessionId == sessionId;

            default:
                return false;
        }
    }

    private static bool IsLikelyConcurrentRequest(RefreshTokenValidationResult validation, DateTimeOffset now, TimeSpan window)
    {
        if (validation.State != RefreshTokenValidationState.Consumed)
            return false;

        if (validation.ConsumedAt is not DateTimeOffset consumedAt)
            return false;

        if (validation.ReplacedByTokenHash is null)
            return false;

        var elapsed = now - consumedAt;

        return elapsed >= TimeSpan.Zero && elapsed <= window;
    }

    private static bool MatchesExpectedIdentity(AuthFlowContext flow, RefreshTokenRotationContext context, RefreshTokenValidationResult validation)
    {
        if (context.ExpectedIdentity is not { } expected)
        {
            return true;
        }

        if (flow.EffectiveMode is not (UAuthMode.PureJwt or UAuthMode.SemiHybrid))
        {
            return false;
        }

        return expected.Tenant == flow.Tenant &&
               validation.Tenant == expected.Tenant &&
               validation.UserKey == expected.UserKey &&
               validation.DeviceId == expected.DeviceId &&
               validation.SessionId == expected.SessionId;
    }

    private async Task<bool> TouchHybridSessionAsync(AuthFlowContext flow, RefreshTokenRotationContext context, CancellationToken ct)
    {
        if (context.SessionValidation is not { IsValid: true } validation)
            return false;

        var policy = new SessionTouchPolicy
        {
            TouchInterval = flow.Options.Session.TouchInterval,
            Lifetime = flow.Options.Token.SessionIdLifetime,
            SlidingExpiration = flow.Options.Session.SlidingExpiration,
            IdleTimeout = flow.Options.Session.IdleTimeout
        };

        var refresh = await _sessionTouch.RefreshAsync(
            validation,
            policy,
            context.TouchMode,
            context.Now,
            ct);

        return refresh.IsSuccess && refresh.SessionId == context.ExpectedSessionId;
    }

    private sealed class RotationRejectedException(RefreshRotationDisposition disposition) : Exception
    {
        public RefreshRotationDisposition Disposition { get; } = disposition;
    }
}
