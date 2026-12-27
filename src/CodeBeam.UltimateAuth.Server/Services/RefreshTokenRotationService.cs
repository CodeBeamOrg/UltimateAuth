using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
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


    public RefreshTokenRotationService(IRefreshTokenValidator validator, IRefreshTokenStoreFactory storeFactory, ITokenIssuer tokenIssuer, IUserClaimsProvider claimsProvider, IPrimaryUserIdentifierProvider primaryIdentifiers, IUserProfileSnapshotProvider userProfiles, ISessionLineageValidator lineageValidator, ISessionTouchService sessionTouch, IUserRuntimeStateProvider users, IUAuthAtomicExecutor atomicExecutor, ISessionStoreFactory sessionStoreFactory)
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
    }

    // TODO: Handle reuse detection and make flow knows situation, but don't make security branch.
    public async Task<RefreshTokenRotationExecution> RotateAsync(AuthFlowContext flow, RefreshTokenRotationContext context, CancellationToken ct = default)
    {
        if (flow.EffectiveMode == UAuthMode.PureOpaque || !flow.Options.Token.IssueRefreshToken)
        {
            return Failed();
        }

        var validation = await _validator.ValidateAsync(
            new RefreshTokenValidationContext
            {
                Tenant = flow.Tenant,
                RefreshToken = context.RefreshToken,
                Now = context.Now,
                Device = context.Device,
                ExpectedSessionId = context.ExpectedSessionId,
                DeviceMismatchBehavior = flow.Options.Session.DeviceMismatchBehavior
            },
            ct);

        if (!MatchesExpectedIdentity(flow, context, validation))
            return Failed();

        if (validation.State == RefreshTokenValidationState.Consumed)
        {
            var window = flow.Options.Token.RefreshTokenConcurrentRequestWindow;

            if (!IsLikelyConcurrentRequest(validation, context.Now, window))
            {
                await HandleReplayAsync(validation, context.Now, ct);
            }

            return Failed();
        }

        if (!validation.IsValid || validation.UserKey is not UserKey userKey || string.IsNullOrWhiteSpace(validation.TokenHash))
            return Failed();

        if (validation.Tenant != flow.Tenant)
            return Failed();

        if (validation.RefreshChainId is not { } refreshChainId || refreshChainId.Value == Guid.Empty)
            return Failed();

        if (flow.EffectiveMode == UAuthMode.SemiHybrid)
        {
            if (validation.SessionId is null ||
                validation.SessionChainId is null ||
                validation.UserKey is null ||
                validation.DeviceId is null)
            {
                return Failed();
            }
        }
        else if (!await ValidateModeBindingAsync(flow, context, validation, ct))
        {
            return Failed();
        }

        var owner = await _users.GetAsync(validation.Tenant, userKey, ct);

        if (owner is not { Exists: true, IsDeleted: false, CanAuthenticate: true })
            return Failed();

        if (owner.SecurityVersion != validation.OwnerSecurityVersion)
        {
            return Failed();
        }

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
            return Failed();

        var accessToken = await _tokenIssuer.IssueAccessTokenAsync(flow, tokenContext, ct);

        if (flow.EffectiveMode is UAuthMode.PureJwt or UAuthMode.SemiHybrid)
        {
            if (accessToken.Format != TokenFormat.Jwt)
            {
                throw new InvalidOperationException("JWT authentication modes must issue JWT access tokens.");
            }
        }

        bool consumed;

        try
        {
            consumed = await _atomicExecutor.ExecuteAsync(
                async atomicCt =>
                {
                    var acquired = await _users.TryAcquireAuthenticationFenceAsync(validation.Tenant, userKey, validation.OwnerSecurityVersion, atomicCt);

                    if (!acquired)
                        return false;

                    if (flow.EffectiveMode == UAuthMode.SemiHybrid && !await ValidateModeBindingAsync(flow, context, validation, atomicCt))
                        throw new RotationRejectedException();

                    if (flow.EffectiveMode == UAuthMode.Hybrid && !await TouchHybridSessionAsync(flow, context, atomicCt))
                        throw new RotationRejectedException();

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
                        return await ConsumeAndReplaceAsync(atomicCt);
                    }

                    if (validation.SessionId is not AuthSessionId sessionId ||
                        validation.SessionChainId is not SessionChainId chainId)
                    {
                        return false;
                    }

                    var sessionStore = _sessionStoreFactory.Create(validation.Tenant);

                    return await sessionStore.ExecuteAsync(
                        async sessionCt =>
                        {
                            var lineageAcquired = await sessionStore.TryAcquireLineageFenceAsync(userKey, sessionId, chainId, context.Now, sessionCt);

                            if (!lineageAcquired)
                                throw new RotationRejectedException();

                            if (!await ConsumeAndReplaceAsync(sessionCt))
                                throw new RotationRejectedException();

                            return true;
                        },
                        atomicCt);
                },
                ct);
        }
        catch (RotationRejectedException)
        {
            return Failed();
        }

        if (!consumed)
            return Failed();

        return new RefreshTokenRotationExecution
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
        };
    }

    private static RefreshTokenRotationExecution Failed()
        => new() { Result = RefreshTokenRotationResult.Failed() };

    private async Task HandleReplayAsync(RefreshTokenValidationResult validation, DateTimeOffset now, CancellationToken ct)
    {
        var store = _storeFactory.Create(validation.Tenant);

        await store.ExecuteAsync(
            async transactionCt =>
            {
                if (validation.SessionChainId is SessionChainId sessionChainId)
                {
                    await store.RevokeBySessionChainAsync(sessionChainId, now, transactionCt);

                    return;
                }

                if (validation.SessionId is AuthSessionId sessionId)
                {
                    await store.RevokeBySessionAsync(sessionId, now, transactionCt);

                    return;
                }

                if (validation.RefreshChainId is { } refreshChainId && refreshChainId.Value != Guid.Empty)
                {
                    await store.RevokeByRefreshChainAsync(refreshChainId, now, transactionCt);
                }
            },
            ct);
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

    private sealed class RotationRejectedException : Exception
    {
    }
}
