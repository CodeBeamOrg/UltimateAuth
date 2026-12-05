using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Core.Security;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Credentials;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Users;
using CodeBeam.UltimateAuth.Users.Contracts;

// TODO: Identifier-based throttling, Exponential lockout

namespace CodeBeam.UltimateAuth.Server.Flows;

internal sealed class LoginOrchestrator : ILoginOrchestrator, IInternalLoginOrchestrator
{
    private readonly ILoginIdentifierResolver _identifierResolver;
    private readonly IEnumerable<ICredentialProvider> _credentialProviders; // authentication
    private readonly IUserRuntimeStateProvider _users; // eligible
    private readonly ILoginAuthority _authority;
    private readonly ISessionOrchestrator _sessionOrchestrator;
    private readonly ITokenIssuer _tokens;
    private readonly IUserClaimsProvider _claimsProvider;
    private readonly ISessionStoreFactory _storeFactory;
    private readonly IAuthenticationSecurityManager _authenticationSecurityManager; // runtime risk
    private readonly UAuthEventDispatcher _events;
    private readonly LoginPasswordVerification _passwordVerification;
    private readonly IPrimaryUserIdentifierProvider _primaryIdentifiers;
    private readonly IUserProfileSnapshotProvider _userProfiles;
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

        if (flow.EffectiveMode is UAuthMode.PureJwt or UAuthMode.SemiHybrid &&
            loginExecution.Mode == LoginExecutionMode.Commit &&
            !request.RequestTokens)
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
                    return CreateFailure(flow, AuthFailureReason.LockedOut, accountState.LockedUntil, remainingAttempts: 0);
                }

                factorState = await _authenticationSecurityManager.GetOrCreateFactorAsync(flow.Tenant, userKey.Value, request.CredentialType, ct);

                if (factorState.IsLocked(now))
                {
                    await _passwordVerification.VerifyDummyAsync(request.Secret, ct);
                    return CreateFailure(flow, AuthFailureReason.LockedOut, factorState.LockedUntil, remainingAttempts: 0);
                }

                foreach (var provider in _credentialProviders)
                {
                    var credentials = await provider.GetByUserAsync(flow.Tenant, userKey.Value, ct);

                    foreach (var credential in credentials)
                    {
                        if (credential.Type != request.CredentialType || credential.IsDeleted || !credential.Security.IsUsable(now))
                            continue;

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

        async Task<bool> IsOwnerCurrentAsync(CancellationToken innerCt)
        {
            return await _users.IsAuthenticationStateCurrentAsync(flow.Tenant, userKey.Value, initialUserState.SecurityVersion, innerCt);
        }

        if (!performedPasswordVerification)
        {
            await _passwordVerification.VerifyDummyAsync(request.Secret, ct);
        }

        // TODO: Add create-time uniqueness guard for chain id for concurrency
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

        // TODO: Add accountState here, currently it only checks factor state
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

                if (!loginExecution.SuppressFailureAttempt)
                {
                    factorState = await _authenticationSecurityManager.MutateFactorAsync(
                        flow.Tenant,
                        userKey.Value,
                        request.CredentialType,
                        state => state.RegisterFailure(
                            now,
                            flow.Options.Login.MaxFailedAttempts,
                            flow.Options.Login.LockoutDuration,
                            flow.Options.Login.FailureWindow,
                            flow.Options.Login.ExtendLockOnFailure),
                        ct);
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

                return CreateFailure(
                    flow,
                    factorState.IsLocked(now)
                        ? AuthFailureReason.LockedOut
                        : decision.FailureReason ?? AuthFailureReason.InvalidCredentials,
                    lockedUntil,
                    remainingAttempts);
            }

            return CreateFailure(flow, decision.FailureReason ?? AuthFailureReason.InvalidCredentials);
        }


        if (decision.Kind == LoginDecisionKind.Challenge)
        {
            return LoginResult.Continue(new LoginContinuation
            {
                Type = LoginContinuationType.Mfa
            });
        }

        if (!credentialsValid || userKey is null)
            return CreateFailure(flow, AuthFailureReason.InvalidCredentials);

        if (initialUserState is null)
        {
            return CreateFailure(flow, AuthFailureReason.InvalidCredentials);
        }

        var isCurrent = await _users.IsAuthenticationStateCurrentAsync(flow.Tenant, userKey.Value, initialUserState.SecurityVersion, ct);

        if (!isCurrent)
        {
            return CreateFailure(flow, AuthFailureReason.InvalidCredentials);
        }

        // After this point, the login is successful. We can reset any failure counts and proceed to create a session.
        if (loginExecution.Mode == LoginExecutionMode.Preview)
        {
            return LoginResult.SuccessPreview();
        }

        if (!loginExecution.SuppressSuccessReset && factorState is not null)
        {
            factorState = await _authenticationSecurityManager.MutateFactorAsync(
                flow.Tenant,
                userKey.Value,
                request.CredentialType,
                state => state.RegisterSuccess(),
                ct);
        }

        var claims = await _claimsProvider.GetClaimsAsync(flow.Tenant, userKey.Value, ct);

        if (flow.EffectiveMode == UAuthMode.PureJwt)
        {
            var identifiers = await _primaryIdentifiers.GetAsync(flow.Tenant, userKey.Value, ct);

            var profile = await _userProfiles.GetAsync(flow.Tenant, userKey.Value, ProfileKey.Default, ct);

            if (!await IsOwnerCurrentAsync(ct))
            {
                return CreateFailure(flow, AuthFailureReason.InvalidCredentials);
            }

            var tokenContext = new TokenIssuanceContext
            {
                Tenant = flow.Tenant,
                UserKey = userKey.Value,
                Claims = claims,
                SessionId = null,
                SessionChainId = null,
                DeviceId = deviceId,

                PrimaryUserName = identifiers?.UserName,
                DisplayName = profile?.DisplayName,
                TimeZone = profile?.TimeZone,
                AuthenticatedAt = now,
                OwnerSecurityVersion = initialUserState.SecurityVersion
            };

            var accessToken = await _tokens.IssueAccessTokenAsync(flow, tokenContext, ct);

            if (accessToken.Format != TokenFormat.Jwt)
            {
                throw new InvalidOperationException("PureJwt must issue a JWT access token.");
            }

            var refreshIssuance = await _tokens.IssueRefreshTokenAsync(flow, tokenContext, RefreshTokenPersistence.Persist, ct);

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

            await _events.DispatchAsync(new UserLoggedInContext(flow.Tenant, userKey.Value, now, flow.Device, sessionId: null));

            return LoginResult.Success(authTokens);
        }

        var sessionContext = new SessionIssuanceContext
        {
            Tenant = flow.Tenant,
            UserKey = userKey.Value,
            Now = now,
            Device = flow.Device,
            Claims = claims,
            ChainId = chainId,
            Metadata = SessionMetadata.Empty,
            Mode = flow.EffectiveMode,
            SessionOptions = flow.Options.Session,
            TokenOptions = flow.Options.Token,
            OwnerSecurityVersion = initialUserState.SecurityVersion
        };

        var authContext = flow.ToAuthContext(now);

        IssuedSession issuedSession;

        if (!await IsOwnerCurrentAsync(ct))
        {
            return CreateFailure(flow, AuthFailureReason.InvalidCredentials);
        }

        try
        {
            issuedSession = await _sessionOrchestrator.ExecuteAsync(authContext, new CreateLoginSessionCommand(sessionContext), ct);
        }
        catch (UAuthConflictException ex)
            when (ex.Code == "device_limit_exceeded")
        {
            return LoginResult.Failed(AuthFailureReason.DeviceLimitExceeded);
        }

        AuthTokens? tokens = null;

        if (request.RequestTokens)
        {
            var identifiers = flow.EffectiveMode == UAuthMode.SemiHybrid
                ? await _primaryIdentifiers.GetAsync(flow.Tenant, userKey.Value, ct)
                : null;

            var profile = flow.EffectiveMode == UAuthMode.SemiHybrid
                ? await _userProfiles.GetAsync(flow.Tenant, userKey.Value, ProfileKey.Default, ct)
                : null;

            var tokenContext = new TokenIssuanceContext
            {
                Tenant = flow.Tenant,
                UserKey = userKey.Value,
                SessionId = issuedSession.Session.SessionId,
                SessionChainId = issuedSession.Session.ChainId,
                DeviceId = deviceId,
                Claims = claims,

                PrimaryUserName = identifiers?.UserName,
                DisplayName = profile?.DisplayName,
                TimeZone = profile?.TimeZone,
                AuthenticatedAt = now,
                OwnerSecurityVersion = initialUserState.SecurityVersion
            };

            var accessToken = await _tokens.IssueAccessTokenAsync(flow, tokenContext, ct);

            if (flow.EffectiveMode == UAuthMode.SemiHybrid && accessToken.Format != TokenFormat.Jwt)
            {
                throw new InvalidOperationException(
                    "SemiHybrid must issue a JWT access token.");
            }

            var refreshIssuance = await _tokens.IssueRefreshTokenAsync(flow, tokenContext, RefreshTokenPersistence.Persist, ct);

            tokens = new AuthTokens
            {
                AccessToken = accessToken,
                RefreshToken = refreshIssuance is null ? null : new RefreshTokenInfo { Token = refreshIssuance.Token, ExpiresAt = refreshIssuance.ExpiresAt }
            };
        }

        await _events.DispatchAsync(new UserLoggedInContext(flow.Tenant, userKey.Value, now, flow.Device, issuedSession.Session.SessionId));

        if (flow.EffectiveMode == UAuthMode.SemiHybrid)
        {
            if (tokens?.AccessToken?.Format != TokenFormat.Jwt)
            {
                throw new InvalidOperationException("SemiHybrid login requires a JWT.");
            }

            return LoginResult.Success(tokens);
        }

        return LoginResult.Success(issuedSession.Session.SessionId, tokens);
    }

    private static LoginResult CreateFailure(AuthFlowContext flow, AuthFailureReason reason, DateTimeOffset? lockedUntil = null, int? remainingAttempts = null)
    {
        if (!flow.Options.Login.IncludeFailureDetails)
            return LoginResult.Failed(AuthFailureReason.InvalidCredentials);

        return LoginResult.Failed(reason, lockedUntil, remainingAttempts);
    }
}
