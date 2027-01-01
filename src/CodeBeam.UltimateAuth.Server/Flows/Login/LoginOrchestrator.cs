using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Server.Events;
using CodeBeam.UltimateAuth.Core.Security;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Credentials;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Security;
using CodeBeam.UltimateAuth.Users;
using CodeBeam.UltimateAuth.Users.Contracts;

// TODO: Identifier-based throttling, Exponential lockout

namespace CodeBeam.UltimateAuth.Server.Flows;

internal sealed class LoginOrchestrator : ILoginOrchestrator, IInternalLoginOrchestrator
{
    private readonly ILoginIdentifierResolver _identifierResolver;
    private readonly IEnumerable<ICredentialProvider> _credentialProviders;
    private readonly IUserRuntimeStateProvider _users;
    private readonly ILoginAuthority _authority;
    private readonly ISessionOrchestrator _sessionOrchestrator;
    private readonly ITokenIssuer _tokens;
    private readonly IUserClaimsProvider _claimsProvider;
    private readonly ISessionStoreFactory _storeFactory;
    private readonly IAuthenticationSecurityManager _authenticationSecurityManager;
    private readonly UAuthEventDispatcher _events;
    private readonly LoginPasswordVerification _passwordVerification;
    private readonly IPrimaryUserIdentifierProvider _primaryIdentifiers;
    private readonly IUserProfileSnapshotProvider _userProfiles;
    private readonly IUAuthAtomicExecutor _atomicExecutor;
    private readonly IClock _clock;

    public LoginOrchestrator(
        ILoginIdentifierResolver identifierResolver,
        IEnumerable<ICredentialProvider> credentialProviders,
        IUserRuntimeStateProvider users,
        ILoginAuthority authority,
        ISessionOrchestrator sessionOrchestrator,
        ITokenIssuer tokens,
        IUserClaimsProvider claimsProvider,
        ISessionStoreFactory storeFactory,
        IAuthenticationSecurityManager authenticationSecurityManager,
        UAuthEventDispatcher events,
        LoginPasswordVerification passwordVerification,
        IPrimaryUserIdentifierProvider primaryIdentifiers,
        IUserProfileSnapshotProvider userProfiles,
        IUAuthAtomicExecutor atomicExecutor,
        IClock clock)
    {
        _identifierResolver = identifierResolver;
        _credentialProviders = credentialProviders;
        _users = users;
        _authority = authority;
        _sessionOrchestrator = sessionOrchestrator;
        _tokens = tokens;
        _claimsProvider = claimsProvider;
        _storeFactory = storeFactory;
        _authenticationSecurityManager = authenticationSecurityManager;
        _events = events;
        _passwordVerification = passwordVerification;
        _primaryIdentifiers = primaryIdentifiers;
        _userProfiles = userProfiles;
        _atomicExecutor = atomicExecutor;
        _clock = clock;
    }

    public Task<LoginResult> LoginAsync(AuthFlowContext flow, LoginRequest request, CancellationToken ct = default)
        => LoginAsync(flow, request, new LoginExecutionOptions { Mode = LoginExecutionMode.Commit }, ct);

    public async Task<LoginResult> LoginAsync(AuthFlowContext flow, LoginRequest request, LoginExecutionOptions loginExecution, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (flow.Device.DeviceId is not DeviceId deviceId)
            throw new UAuthConflictException("Device id could not resolved.");

        if (request.CredentialType != CredentialType.Password)
            throw new UAuthValidationException("unsupported_credential_type");

        if (flow.EffectiveMode is UAuthMode.PureJwt or UAuthMode.SemiHybrid && loginExecution.Mode == LoginExecutionMode.Commit && !request.RequestTokens)
        {
            throw new UAuthValidationException("jwt_mode_requires_token_delivery");
        }

        var now = _clock.UtcNow;

        var resolution = await _identifierResolver.ResolveAsync(flow.Tenant, request.Identifier, ct);

        var userKey = resolution?.UserKey;

        bool userExists = false;
        bool credentialsValid = false;
        bool performedPasswordVerification = false;

        UserRuntimeRecord? initialUserState = null;

        AuthenticationSecurityState? accountState = null;
        AuthenticationSecurityState? factorState = null;

        if (userKey is not null)
        {
            initialUserState = await _users.GetAsync(flow.Tenant, userKey.Value, ct);

            if (initialUserState is { Exists: true, CanAuthenticate: true, IsDeleted: false })
            {
                userExists = true;

                accountState = await _authenticationSecurityManager.GetOrCreateAccountAsync(flow.Tenant, userKey.Value, ct);

                if (accountState.IsLocked(now))
                {
                    await _passwordVerification.VerifyDummyAsync(request.Secret, ct);

                    return await ObserveRejectionAsync(flow, loginExecution, userKey,
                        CreateFailure(flow, AuthFailureReason.LockedOut, accountState.LockedUntil, remainingAttempts: 0));
                }

                factorState = await _authenticationSecurityManager.GetOrCreateFactorAsync(flow.Tenant, userKey.Value, request.CredentialType, ct);

                if (factorState.IsLocked(now))
                {
                    await _passwordVerification.VerifyDummyAsync(request.Secret, ct);

                    return await ObserveRejectionAsync(flow, loginExecution, userKey,
                        CreateFailure(flow, AuthFailureReason.LockedOut, factorState.LockedUntil, remainingAttempts: 0));
                }

                foreach (var provider in _credentialProviders)
                {
                    var credentials = await provider.GetByUserAsync(flow.Tenant, userKey.Value, ct);

                    foreach (var credential in credentials)
                    {
                        if (credential.Type != request.CredentialType || credential.IsDeleted || !credential.Security.IsUsable(now))
                        {
                            continue;
                        }

                        performedPasswordVerification = true;

                        if (await _passwordVerification.VerifyCredentialAsync(provider, credential, request.Secret, ct))
                        {
                            credentialsValid = true;
                            break;
                        }
                    }

                    if (credentialsValid)
                        break;
                }
            }
        }

        if (!performedPasswordVerification)
        {
            await _passwordVerification.VerifyDummyAsync(request.Secret, ct);
        }

        // TODO: Add create-time uniqueness guard for chain id for concurrency.
        SessionChainId? chainId = null;

        if (flow.EffectiveMode != UAuthMode.PureJwt && userKey is not null)
        {
            var sessionStore = _storeFactory.Create(flow.Tenant);

            var chain = await sessionStore.GetChainByDeviceAsync(userKey.Value, deviceId, ct);

            if (chain is not null && chain.GetState(now, flow.Options.Session.IdleTimeout) == SessionState.Active)
            {
                chainId = chain.ChainId;
            }
        }

        // TODO: Add accountState here, currently it only checks factor state.
        var decisionContext = new LoginDecisionContext
        {
            Tenant = flow.Tenant,
            Identifier = request.Identifier,
            CredentialsValid = credentialsValid,
            UserExists = userExists,
            UserKey = userKey,
            SecurityState = factorState,
            IsChained = chainId is not null
        };

        var decision = _authority.Decide(decisionContext);

        if (decision.Kind == LoginDecisionKind.Deny)
        {
            if (userKey is not null && userExists && factorState is not null)
            {
                DateTimeOffset? lockedUntil = null;
                int? remainingAttempts = null;
                AuthenticationSecurityState? newLock = null;

                if (!loginExecution.SuppressFailureAttempt)
                {
                    AuthenticationSecurityState RegisterFailure(AuthenticationSecurityState state) => state.RegisterFailure(
                        now, flow.Options.Login.MaxFailedAttempts, flow.Options.Login.LockoutDuration,
                        flow.Options.Login.FailureWindow, flow.Options.Login.ExtendLockOnFailure);

                    if (_events.HasObservers<AccountLockedContext>() &&
                        _authenticationSecurityManager is AuthenticationSecurityManager manager)
                    {
                        var (before, after) = await manager.MutateFactorWithOutcomeAsync(
                            flow.Tenant, userKey.Value, request.CredentialType, RegisterFailure, ct);
                        factorState = after;
                        if (!before.IsLocked(now) && after.IsLocked(now))
                            newLock = after;
                    }
                    else
                    {
                        factorState = await _authenticationSecurityManager.MutateFactorAsync(
                            flow.Tenant, userKey.Value, request.CredentialType, RegisterFailure, ct);
                    }
                }

                if (flow.Options.Login.IncludeFailureDetails)
                {
                    var stateForResponse = factorState;

                    if (stateForResponse.IsLocked(now))
                    {
                        lockedUntil = stateForResponse.LockedUntil;
                        remainingAttempts = 0;
                    }
                    else if (flow.Options.Login.MaxFailedAttempts > 0)
                    {
                        remainingAttempts = flow.Options.Login.MaxFailedAttempts - stateForResponse.FailedAttempts;
                    }
                }

                var rejection = CreateFailure(
                    flow,
                    factorState.IsLocked(now)
                        ? AuthFailureReason.LockedOut
                        : decision.FailureReason ?? AuthFailureReason.InvalidCredentials,
                    lockedUntil,
                    remainingAttempts);
                return await ObserveRejectionAsync(flow, loginExecution, userKey, rejection, newLock);
            }

            return await ObserveRejectionAsync(flow, loginExecution, initialUserState is { Exists: true } ? userKey : null,
                CreateFailure(flow, decision.FailureReason ?? AuthFailureReason.InvalidCredentials));
        }

        if (decision.Kind == LoginDecisionKind.Challenge)
        {
            return LoginResult.Continue(
                new LoginContinuation
                {
                    Type = LoginContinuationType.Mfa
                });
        }

        if (!credentialsValid || userKey is null || initialUserState is null)
        {
            return await ObserveRejectionAsync(flow, loginExecution, initialUserState is { Exists: true } ? userKey : null,
                CreateFailure(flow, AuthFailureReason.InvalidCredentials));
        }

        var authenticatedUserKey = userKey.Value;
        var expectedSecurityVersion = initialUserState.SecurityVersion;

        // Preview does not issue authentication surrogates.
        // Therefore, a runtime state check is sufficient here.
        if (loginExecution.Mode == LoginExecutionMode.Preview)
        {
            var isCurrent = await _users.IsAuthenticationStateCurrentAsync(flow.Tenant, authenticatedUserKey, expectedSecurityVersion, ct);

            if (!isCurrent)
            {
                return CreateFailure(flow, AuthFailureReason.InvalidCredentials);
            }

            return LoginResult.SuccessPreview();
        }

        var issuanceCompleted = false;
        LoginResult result;

        var atomicRequirement = flow.EffectiveMode == UAuthMode.PureJwt
            ? UAuthAtomicRequirement.Default
            : UAuthAtomicRequirement.Serializable;

        try
        {
            result = await _atomicExecutor.ExecuteAsync<LoginResult>(
                async atomicCt =>
                {
                    issuanceCompleted = false;
                    var acquired = await _users.TryAcquireAuthenticationFenceAsync(flow.Tenant, authenticatedUserKey, expectedSecurityVersion, atomicCt);

                    if (!acquired)
                    {
                        return CreateFailure(flow, AuthFailureReason.InvalidCredentials);
                    }

                    if (!loginExecution.SuppressSuccessReset && factorState is not null)
                    {
                        await _authenticationSecurityManager
                            .MutateFactorAsync(
                                flow.Tenant,
                                authenticatedUserKey,
                                request.CredentialType,
                                state => state.RegisterSuccess(),
                                atomicCt);
                    }

                    var claims = await _claimsProvider.GetClaimsAsync(flow.Tenant, authenticatedUserKey, atomicCt);

                    // PureJwt does not create session lineage.
                    if (flow.EffectiveMode == UAuthMode.PureJwt)
                    {
                        var identifiers = await _primaryIdentifiers.GetAsync(flow.Tenant, authenticatedUserKey, atomicCt);
                        var profile = await _userProfiles.GetAsync(flow.Tenant, authenticatedUserKey, ProfileKey.Default, atomicCt);

                        var tokenContext = new TokenIssuanceContext
                        {
                            Tenant = flow.Tenant,
                            UserKey = authenticatedUserKey,
                            Claims = claims,

                            SessionId = null,
                            SessionChainId = null,
                            DeviceId = deviceId,

                            PrimaryUserName = identifiers?.UserName,
                            DisplayName = profile?.DisplayName,
                            TimeZone = profile?.TimeZone,

                            AuthenticatedAt = now,
                            OwnerSecurityVersion = expectedSecurityVersion
                        };

                        var accessToken = await _tokens.IssueAccessTokenAsync(flow, tokenContext, atomicCt);

                        if (accessToken.Format != TokenFormat.Jwt)
                        {
                            throw new InvalidOperationException("PureJwt must issue a JWT access token.");
                        }

                        var refreshIssuance = await _tokens.IssueRefreshTokenAsync(flow, tokenContext, RefreshTokenPersistence.Persist, atomicCt);

                        var authTokens = new AuthTokens
                        {
                            AccessToken = accessToken,
                            RefreshToken = refreshIssuance is null
                                ? null
                                : new RefreshTokenInfo
                                {
                                    Token = refreshIssuance.Token,
                                    ExpiresAt = refreshIssuance.ExpiresAt
                                }
                        };

                        issuanceCompleted = true;
                        return LoginResult.Success(authTokens);
                    }

                    SessionChainId? currentChainId = null;
                    var sessionStore = _storeFactory.Create(flow.Tenant);
                    var currentChain = await sessionStore.GetChainByDeviceAsync(authenticatedUserKey, deviceId, atomicCt);

                    if (currentChain is not null && currentChain.GetState(now, flow.Options.Session.IdleTimeout) == SessionState.Active)
                    {
                        currentChainId = currentChain.ChainId;
                    }

                    // PureOpaque, Hybrid and SemiHybrid.
                    var sessionContext = new SessionIssuanceContext
                    {
                        Tenant = flow.Tenant,
                        UserKey = authenticatedUserKey,
                        Now = now,
                        Device = flow.Device,
                        Claims = claims,
                        ChainId = currentChainId,
                        Metadata = SessionMetadata.Empty,
                        Mode = flow.EffectiveMode,
                        SessionOptions = flow.Options.Session,
                        TokenOptions = flow.Options.Token,
                        OwnerSecurityVersion = expectedSecurityVersion
                    };

                    var authContext = flow.ToAuthContext(now);

                    var issuedSession = await _sessionOrchestrator.ExecuteAsync(authContext, new CreateLoginSessionCommand(sessionContext), atomicCt);

                    AuthTokens? tokens = null;

                    if (request.RequestTokens)
                    {
                        var identifiers =
                            flow.EffectiveMode == UAuthMode.SemiHybrid
                                ? await _primaryIdentifiers.GetAsync(flow.Tenant, authenticatedUserKey, atomicCt)
                                : null;

                        var profile =
                            flow.EffectiveMode == UAuthMode.SemiHybrid
                                ? await _userProfiles.GetAsync(flow.Tenant, authenticatedUserKey, ProfileKey.Default, atomicCt)
                                : null;

                        var tokenContext = new TokenIssuanceContext
                        {
                            Tenant = flow.Tenant,
                            UserKey = authenticatedUserKey,
                            SessionId = issuedSession.Session.SessionId,
                            SessionChainId = issuedSession.Session.ChainId,

                            DeviceId = deviceId,
                            Claims = claims,

                            PrimaryUserName = identifiers?.UserName,
                            DisplayName = profile?.DisplayName,
                            TimeZone = profile?.TimeZone,

                            AuthenticatedAt = now,
                            OwnerSecurityVersion = expectedSecurityVersion
                        };

                        var accessToken = await _tokens.IssueAccessTokenAsync(flow, tokenContext, atomicCt);

                        if (flow.EffectiveMode == UAuthMode.SemiHybrid && accessToken.Format != TokenFormat.Jwt)
                        {
                            throw new InvalidOperationException("SemiHybrid must issue a JWT access token.");
                        }

                        var refreshIssuance = await _tokens.IssueRefreshTokenAsync(flow, tokenContext, RefreshTokenPersistence.Persist, atomicCt);

                        tokens = new AuthTokens
                        {
                            AccessToken = accessToken,

                            RefreshToken = refreshIssuance is null
                                ? null
                                : new RefreshTokenInfo
                                {
                                    Token = refreshIssuance.Token,
                                    ExpiresAt = refreshIssuance.ExpiresAt
                                }
                        };
                    }

                    issuanceCompleted = true;
                    if (flow.EffectiveMode == UAuthMode.SemiHybrid)
                    {
                        if (tokens?.AccessToken?.Format != TokenFormat.Jwt)
                        {
                            throw new InvalidOperationException("SemiHybrid login requires a JWT.");
                        }

                        return LoginResult.Success(tokens);
                    }

                    // PureOpaque and Hybrid.
                    return LoginResult.Success(issuedSession.Session.SessionId, tokens);
                },
                atomicRequirement,
                ct);
        }
        catch (UAuthConflictException ex)
            when (ex.Code == "device_limit_exceeded")
        {
            return LoginResult.Failed(AuthFailureReason.DeviceLimitExceeded);
        }
        catch (UAuthConflictException ex)
            when (ex.Code is
                "authentication_security_state_changed" or
                "user_not_available_for_authentication" or
                "session_root_owner_security_version_mismatch")
        {
            return CreateFailure(flow, AuthFailureReason.InvalidCredentials);
        }

        // Dispatch only after successful atomic execution.
        if (issuanceCompleted && _events.HasObservers<UserLoggedInContext>() &&
            AuthEventArguments.IsResourceTenant(flow.Tenant) &&
            AuthEventArguments.IsSubject(authenticatedUserKey) && Enum.IsDefined(flow.EffectiveMode))
        {
            var metadata = new AuthEventMetadata(Guid.NewGuid(), _clock.UtcNow);
            await _events.DispatchAsync(new UserLoggedInContext(metadata, flow.Tenant, authenticatedUserKey, flow.EffectiveMode));
        }

        return result;
    }

    private async Task<LoginResult> ObserveRejectionAsync(AuthFlowContext flow, LoginExecutionOptions execution,
        UserKey? subject, LoginResult rejection, AuthenticationSecurityState? newLock = null)
    {
        if (execution.Mode == LoginExecutionMode.Commit && _events.HasObservers<UserLoginFailedContext>() &&
            AuthEventArguments.IsResourceTenant(flow.Tenant) && Enum.IsDefined(flow.EffectiveMode) &&
            (subject is null || AuthEventArguments.IsSubject(subject.Value)))
        {
            var metadata = new AuthEventMetadata(Guid.NewGuid(), _clock.UtcNow);
            await _events.DispatchAsync(new UserLoginFailedContext(metadata, flow.Tenant, subject, flow.EffectiveMode));
        }

        if (newLock is { LockedUntil: DateTimeOffset lockedUntil } &&
            newLock.Tenant == flow.Tenant && newLock.UserKey == subject &&
            AuthEventArguments.IsResourceTenant(newLock.Tenant) && AuthEventArguments.IsSubject(newLock.UserKey) &&
            AuthEventArguments.IsScope(newLock.Scope, newLock.CredentialType))
        {
            var metadata = new AuthEventMetadata(Guid.NewGuid(), _clock.UtcNow);
            await _events.DispatchAsync(new AccountLockedContext(metadata, newLock.Tenant, newLock.UserKey,
                newLock.Scope, newLock.CredentialType, lockedUntil));
        }

        return rejection;
    }

    private static LoginResult CreateFailure(AuthFlowContext flow, AuthFailureReason reason, DateTimeOffset? lockedUntil = null, int? remainingAttempts = null)
    {
        if (!flow.Options.Login.IncludeFailureDetails)
        {
            return LoginResult.Failed(AuthFailureReason.InvalidCredentials);
        }

        return LoginResult.Failed(reason, lockedUntil, remainingAttempts);
    }
}
