using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Services;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class JwtLogoutServiceTests
{
    private static readonly DateTimeOffset Now = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    private const string RawToken = "refresh-token";
    private const string TokenHash = "refresh-token-hash";

    private static readonly UserKey User = UserKey.New();
    private static readonly AuthSessionId Session = TestIds.Session("logout-session");
    private static readonly SessionChainId Chain = SessionChainId.New();
    private static readonly SessionRootId Root = SessionRootId.New();

    private static readonly RefreshChainId RefreshChain = RefreshChainId.New();

    private readonly Mock<IRefreshTokenValidator> _validator = new(MockBehavior.Strict);
    private readonly Mock<IRefreshTokenStoreFactory> _storeFactory = new(MockBehavior.Strict);
    private readonly Mock<IRefreshTokenStore> _store = new(MockBehavior.Strict);
    private readonly Mock<ISessionLineageValidator> _lineageValidator = new(MockBehavior.Strict);
    private readonly Mock<ISessionIssuer> _sessionIssuer = new(MockBehavior.Strict);
    private readonly Mock<IUserRuntimeStateProvider> _users = new(MockBehavior.Strict);
    private readonly Mock<IUAuthAtomicExecutor> _atomicExecutor = new(MockBehavior.Strict);

    private readonly Mock<IClock> _clock = new(MockBehavior.Strict);

    private readonly JwtLogoutService _sut;
    private readonly List<UserLoggedOutContext> _observed = [];

    private CancellationToken Ct => TestContext.Current.CancellationToken;

    public JwtLogoutServiceTests()
    {
        _clock.SetupGet(x => x.UtcNow).Returns(Now);

        _atomicExecutor
            .Setup(x => x.ExecuteAsync<bool>(
                It.IsAny<Func<CancellationToken, Task<bool>>>(),
                It.IsAny<CancellationToken>()))
            .Returns(
                (Func<CancellationToken, Task<bool>> action,
                    CancellationToken ct) => action(ct));

        _sut = new JwtLogoutService(
            _validator.Object,
            _storeFactory.Object,
            _lineageValidator.Object,
            _sessionIssuer.Object,
            _users.Object,
            _atomicExecutor.Object,
            _clock.Object,
            UAuthEventDispatcherTests.CreateOptionsDispatcher(new UAuthEvents
            {
                OnUserLoggedOut = context =>
                {
                    _observed.Add(context);
                    return Task.CompletedTask;
                }
            }));
    }

    private static AuthFlowContext CreateFlow(
        UAuthMode mode = UAuthMode.PureJwt,
        bool authenticated = false,
        UserKey? user = null,
        SessionSecurityContext? session = null)
    {
        return AuthFlowTestFactory.CreateLogin(
            mode: mode,
            userKey: user,
            session: session,
            isAuthenticated: authenticated);
    }

    private static RefreshTokenValidationResult CreateValidation(AuthFlowContext flow)
    {
        var semiHybrid = flow.EffectiveMode == UAuthMode.SemiHybrid;

        return RefreshTokenValidationResult.Valid(
            new RefreshToken
            {
                TokenHash = TokenHash,
                Tenant = flow.Tenant,
                UserKey = User,
                DeviceId = flow.Device.DeviceId,
                RefreshChainId = RefreshChain,
                SessionId = semiHybrid ? Session : null,
                SessionChainId = semiHybrid ? Chain : null,
                CreatedAt = Now.AddHours(-1),
                ExpiresAt = Now.AddDays(7)
            },
            TokenHash);
    }

    private static SessionValidationResult CreateLineage(
        AuthFlowContext flow,
        TenantKey? tenant = null,
        UserKey? user = null,
        AuthSessionId? session = null,
        SessionChainId? chain = null,
        DeviceId? device = null)
    {
        return SessionValidationResult.Active(
            tenant: tenant ?? flow.Tenant,
            userKey: user ?? User,
            sessionId: session ?? Session,
            chainId: chain ?? Chain,
            rootId: Root,
            claims: ClaimsSnapshot.Empty,
            authenticatedAt: Now.AddHours(-1),
            boundDeviceId: device ?? flow.Device.DeviceId);
    }

    private void SetupValidation(RefreshTokenValidationResult validation)
    {
        _validator
            .Setup(x => x.ValidateAsync(
                It.IsAny<RefreshTokenValidationContext>(),
                Ct))
            .ReturnsAsync(validation);
    }

    private void SetupLineage(SessionValidationResult result)
    {
        _lineageValidator
            .Setup(x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionIdPurpose.MetadataOnly,
                Ct))
            .ReturnsAsync(result);
    }

    private void VerifyNoRevocation()
    {
        Assert.Empty(_observed);
        _storeFactory.VerifyNoOtherCalls();
        _store.VerifyNoOtherCalls();
        _sessionIssuer.VerifyNoOtherCalls();
    }

    // Unsupported modes

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task UnsupportedMode_ShouldReturnFalse(UAuthMode mode)
    {
        var result = await _sut.LogoutAsync(
            CreateFlow(mode),
            RawToken,
            Ct);

        Assert.False(result);

        _clock.VerifyNoOtherCalls();
        _validator.VerifyNoOtherCalls();
        _lineageValidator.VerifyNoOtherCalls();

        VerifyNoRevocation();
    }

    // Missing credential

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t")]
    public async Task MissingRefreshToken_ShouldReturnFalse(string? token)
    {
        var result = await _sut.LogoutAsync(
            CreateFlow(),
            token!,
            Ct);

        Assert.False(result);

        _clock.VerifyNoOtherCalls();
        _validator.VerifyNoOtherCalls();
        _lineageValidator.VerifyNoOtherCalls();

        VerifyNoRevocation();
    }

    // Refresh validation context

    [Theory]
    [InlineData(DeviceMismatchBehavior.Reject)]
    [InlineData(DeviceMismatchBehavior.Allow)]
    public async Task Logout_ShouldPassExpectedValidationContext(DeviceMismatchBehavior behavior)
    {
        var flow = CreateFlow();

        flow.Options.Session.DeviceMismatchBehavior = behavior;

        RefreshTokenValidationContext? captured = null;

        _validator
            .Setup(x => x.ValidateAsync(
                It.IsAny<RefreshTokenValidationContext>(),
                Ct))
            .Callback<RefreshTokenValidationContext, CancellationToken>(
                (context, _) => captured = context)
            .ReturnsAsync(RefreshTokenValidationResult.Invalid());

        var result = await _sut.LogoutAsync(
            flow,
            RawToken,
            Ct);

        Assert.False(result);
        Assert.NotNull(captured);

        Assert.Equal(flow.Tenant, captured.Tenant);
        Assert.Equal(RawToken, captured.RefreshToken);
        Assert.Equal(flow.Device, captured.Device);
        Assert.Equal(Now, captured.Now);
        Assert.Equal(behavior, captured.DeviceMismatchBehavior);

        VerifyNoRevocation();
    }

    // Invalid refresh token

    [Fact]
    public async Task InvalidRefreshToken_ShouldNotRevokeAnything()
    {
        SetupValidation(RefreshTokenValidationResult.Invalid());

        var result = await _sut.LogoutAsync(
            CreateFlow(),
            RawToken,
            Ct);

        Assert.False(result);

        _lineageValidator.VerifyNoOtherCalls();
        VerifyNoRevocation();
    }

    [Fact]
    public async Task MissingRefreshTokenRecord_ShouldNotRevokeAnything()
    {
        SetupValidation(RefreshTokenValidationResult.NotFound());

        var result = await _sut.LogoutAsync(
            CreateFlow(),
            RawToken,
            Ct);

        Assert.False(result);

        _lineageValidator.VerifyNoOtherCalls();
        VerifyNoRevocation();
    }

    // Invalid refresh binding

    [Theory]
    [InlineData("tenant")]
    [InlineData("user")]
    [InlineData("device")]
    [InlineData("refresh-chain")]
    [InlineData("empty-refresh-chain")]
    public async Task InvalidRefreshBinding_ShouldRejectLogout(string mismatch)
    {
        var flow = CreateFlow();
        var validation = CreateValidation(flow);

        validation = mismatch switch
        {
            "tenant" => validation with
            {
                Tenant = default
            },

            "user" => validation with
            {
                UserKey = null
            },

            "device" => validation with
            {
                DeviceId = null
            },

            "refresh-chain" => validation with
            {
                RefreshChainId = null
            },

            "empty-refresh-chain" => validation with
            {
                RefreshChainId = default(RefreshChainId)
            },

            _ => throw new ArgumentOutOfRangeException(
                nameof(mismatch))
        };

        SetupValidation(validation);

        var result = await _sut.LogoutAsync(
            flow,
            RawToken,
            Ct);

        Assert.False(result);

        _lineageValidator.VerifyNoOtherCalls();
        VerifyNoRevocation();
    }

    [Theory]
    [InlineData(UAuthMode.PureJwt)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task AuthenticatedUserMismatch_ShouldRejectLogout(UAuthMode mode)
    {
        var flow = CreateFlow(mode, authenticated: true, user: UserKey.New());
        SetupValidation(CreateValidation(flow));

        var result = await _sut.LogoutAsync(flow, RawToken, Ct);

        Assert.False(result);

        _lineageValidator.VerifyNoOtherCalls();
        VerifyNoRevocation();
    }

    // PureJwt

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PureJwt_ShouldRevokeRefreshChain(bool authenticated)
    {
        var flow = CreateFlow(
            authenticated: authenticated,
            user: authenticated ? User : null);

        var validation = CreateValidation(flow);

        SetupValidation(validation);

        _users
            .Setup(x => x.TryAcquireAuthenticationFenceAsync(
                flow.Tenant,
                User,
                validation.OwnerSecurityVersion,
                Ct))
            .ReturnsAsync(true);

        _storeFactory
            .Setup(x => x.Create(flow.Tenant))
            .Returns(_store.Object);

        _store
            .Setup(x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                Ct))
            .Returns(
                (Func<CancellationToken, Task> action,
                    CancellationToken ct) => action(ct));

        _store
            .Setup(x => x.RevokeByRefreshChainAsync(
                RefreshChain,
                Now,
                Ct))
            .Returns(Task.CompletedTask);

        var result = await _sut.LogoutAsync(
            flow,
            RawToken,
            Ct);

        Assert.True(result);
        var publication = Assert.Single(_observed);
        Assert.Equal(User, publication.SubjectUserKey);
        Assert.Equal(flow.Tenant, publication.Tenant);
        Assert.Equal(UAuthMode.PureJwt, publication.EffectiveMode);
        Assert.Equal(Now, publication.Metadata.OccurredAt);

        _storeFactory.Verify(
            x => x.Create(flow.Tenant),
            Times.Once);

        _store.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                Ct),
            Times.Once);

        _store.Verify(
            x => x.RevokeByRefreshChainAsync(
                RefreshChain,
                Now,
                Ct),
            Times.Once);

        _atomicExecutor.Verify(
            x => x.ExecuteAsync<bool>(
                It.IsAny<Func<CancellationToken, Task<bool>>>(),
                Ct),
            Times.Once);

                _users.Verify(
                    x => x.TryAcquireAuthenticationFenceAsync(
                        flow.Tenant,
                        User,
                        validation.OwnerSecurityVersion,
                        Ct),
                    Times.Once);

        _users.VerifyNoOtherCalls();
        _atomicExecutor.VerifyNoOtherCalls();

        _store.VerifyNoOtherCalls();
        _lineageValidator.VerifyNoOtherCalls();
        _sessionIssuer.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task PureJwt_overlapping_validations_report_completed_commands_after_their_execution_boundaries()
    {
        var flow = CreateFlow();
        var validation = CreateValidation(flow);
        var firstBoundary = new AsyncOperationGate("first logout completion", TimeSpan.FromSeconds(10));
        var executions = 0;
        SetupValidation(validation);
        _users.Setup(service => service.TryAcquireAuthenticationFenceAsync(
            flow.Tenant, User, validation.OwnerSecurityVersion, Ct)).ReturnsAsync(true);
        _storeFactory.Setup(factory => factory.Create(flow.Tenant)).Returns(_store.Object);
        _store.Setup(store => store.ExecuteAsync(It.IsAny<Func<CancellationToken, Task>>(), Ct))
            .Returns((Func<CancellationToken, Task> action, CancellationToken ct) => action(ct));
        _store.Setup(store => store.RevokeByRefreshChainAsync(RefreshChain, Now, Ct)).Returns(Task.CompletedTask);
        _atomicExecutor.Setup(executor => executor.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task<bool>>>(), Ct))
            .Returns(async (Func<CancellationToken, Task<bool>> action, CancellationToken ct) =>
            {
                var first = ++executions == 1;
                if (first)
                    await firstBoundary.ReachAsync(ct);

                return await action(ct);
            });

        var firstLogout = _sut.LogoutAsync(flow, RawToken, Ct);
        try
        {
            await firstBoundary.WaitUntilReachedAsync(Ct);
            Assert.Empty(_observed);
            Assert.True(await _sut.LogoutAsync(flow, RawToken, Ct));
            Assert.Single(_observed);
        }
        finally
        {
            firstBoundary.Release();
            await firstLogout;
        }

        Assert.True(await firstLogout);
        Assert.Equal(2, _observed.Count);
        Assert.NotEqual(_observed[0].Metadata.EventId, _observed[1].Metadata.EventId);
        Assert.All(_observed, context => Assert.Equal(User, context.SubjectUserKey));
    }

    [Fact]
    public async Task PureJwt_WhenAuthenticationFenceRejected_ShouldNotRevokeRefreshChain()
    {
        var flow = CreateFlow();
        var validation = CreateValidation(flow);

        SetupValidation(validation);

        _users
            .Setup(x => x.TryAcquireAuthenticationFenceAsync(
                flow.Tenant,
                User,
                validation.OwnerSecurityVersion,
                Ct))
            .ReturnsAsync(false);

        var result = await _sut.LogoutAsync(
            flow,
            RawToken,
            Ct);

        Assert.False(result);

        _users.Verify(
            x => x.TryAcquireAuthenticationFenceAsync(
                flow.Tenant,
                User,
                validation.OwnerSecurityVersion,
                Ct),
            Times.Once);

        VerifyNoRevocation();

        _lineageValidator.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task PureJwt_SessionBoundRefreshToken_ShouldBeRejected(
        bool hasSession,
        bool hasChain)
    {
        var flow = CreateFlow();

        var validation = CreateValidation(flow) with
        {
            SessionId = hasSession ? Session : null,
            SessionChainId = hasChain ? Chain : null
        };

        SetupValidation(validation);

        var result = await _sut.LogoutAsync(
            flow,
            RawToken,
            Ct);

        Assert.False(result);

        _lineageValidator.VerifyNoOtherCalls();
        VerifyNoRevocation();
    }

    // SemiHybrid

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task SemiHybrid_MissingSessionBinding_ShouldBeRejected(
        bool hasSession,
        bool hasChain)
    {
        var flow = CreateFlow(UAuthMode.SemiHybrid);

        var validation = CreateValidation(flow) with
        {
            SessionId = hasSession ? Session : null,
            SessionChainId = hasChain ? Chain : null
        };

        SetupValidation(validation);

        var result = await _sut.LogoutAsync(
            flow,
            RawToken,
            Ct);

        Assert.False(result);

        _lineageValidator.VerifyNoOtherCalls();
        VerifyNoRevocation();
    }

    [Fact]
    public async Task SemiHybrid_CurrentSessionMismatch_ShouldBeRejected()
    {
        var flow = CreateFlow(
            UAuthMode.SemiHybrid,
            authenticated: true,
            user: User,
            session: new SessionSecurityContext
            {
                UserKey = User,
                SessionId = TestIds.Session("different-session"),
                ChainId = Chain,
                State = SessionState.Active
            });

        SetupValidation(CreateValidation(flow));

        var result = await _sut.LogoutAsync(
            flow,
            RawToken,
            Ct);

        Assert.False(result);

        _lineageValidator.VerifyNoOtherCalls();
        VerifyNoRevocation();
    }

    [Theory]
    [InlineData(SessionState.Revoked)]
    [InlineData(SessionState.Expired)]
    [InlineData(SessionState.NotFound)]
    [InlineData(SessionState.Invalid)]
    [InlineData(SessionState.SecurityMismatch)]
    [InlineData(SessionState.DeviceMismatch)]
    public async Task SemiHybrid_InvalidLineage_ShouldRejectLogout(
        SessionState state)
    {
        var flow = CreateFlow(UAuthMode.SemiHybrid);

        SetupValidation(CreateValidation(flow));

        SetupLineage(
            SessionValidationResult.Invalid(state));

        var result = await _sut.LogoutAsync(
            flow,
            RawToken,
            Ct);

        Assert.False(result);

        VerifyNoRevocation();
    }

    [Theory]
    [InlineData("tenant")]
    [InlineData("user")]
    [InlineData("session")]
    [InlineData("chain")]
    [InlineData("device")]
    public async Task SemiHybrid_LineageBindingMismatch_ShouldRejectLogout(
        string mismatch)
    {
        var flow = CreateFlow(UAuthMode.SemiHybrid);

        SetupValidation(CreateValidation(flow));

        var lineage = mismatch switch
        {
            "tenant" => CreateLineage(
                flow,
                tenant: default(TenantKey)),

            "user" => CreateLineage(
                flow,
                user: UserKey.New()),

            "session" => CreateLineage(
                flow,
                session: TestIds.Session("other-session")),

            "chain" => CreateLineage(
                flow,
                chain: SessionChainId.New()),

            "device" => CreateLineage(
                flow,
                device: DeviceId.Create(
                    "different-device-00000001")),

            _ => throw new ArgumentOutOfRangeException(
                nameof(mismatch))
        };

        SetupLineage(lineage);

        var result = await _sut.LogoutAsync(
            flow,
            RawToken,
            Ct);

        Assert.False(result);

        VerifyNoRevocation();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SemiHybrid_ShouldReturnSessionIssuerResult(
        bool issuerResult)
    {
        var flow = CreateFlow(UAuthMode.SemiHybrid);

        SetupValidation(CreateValidation(flow));

        var lineage = CreateLineage(flow);

        SessionValidationContext? captured = null;

        _lineageValidator
            .Setup(x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionIdPurpose.MetadataOnly,
                Ct))
            .Callback<
                SessionValidationContext,
                SessionIdPurpose,
                CancellationToken>(
                (context, _, _) => captured = context)
            .ReturnsAsync(lineage);

        _sessionIssuer
            .Setup(x => x.LogoutChainAsync(
                flow.Tenant,
                Chain,
                Now,
                Ct))
            .ReturnsAsync(issuerResult);

        var result = await _sut.LogoutAsync(
            flow,
            RawToken,
            Ct);

        Assert.Equal(issuerResult, result);
        if (issuerResult)
        {
            var publication = Assert.Single(_observed);
            Assert.Equal(User, publication.SubjectUserKey);
            Assert.Equal(flow.Tenant, publication.Tenant);
            Assert.Equal(UAuthMode.SemiHybrid, publication.EffectiveMode);
        }
        else
        {
            Assert.Empty(_observed);
        }

        Assert.NotNull(captured);
        Assert.Equal(flow.Tenant, captured.Tenant);
        Assert.Equal(Session, captured.SessionId);
        Assert.Equal(flow.Device, captured.Device);
        Assert.Equal(Now, captured.Now);
        Assert.Same(
            flow.Options.Session,
            captured.SessionOptions);

        _sessionIssuer.Verify(
            x => x.LogoutChainAsync(
                flow.Tenant,
                Chain,
                Now,
                Ct),
            Times.Once);

        _storeFactory.VerifyNoOtherCalls();
        _store.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task SemiHybrid_MatchingAuthenticatedSession_ShouldLogout()
    {
        var flow = CreateFlow(
            UAuthMode.SemiHybrid,
            authenticated: true,
            user: User,
            session: new SessionSecurityContext
            {
                UserKey = User,
                SessionId = Session,
                ChainId = Chain,
                State = SessionState.Active
            });

        SetupValidation(CreateValidation(flow));
        SetupLineage(CreateLineage(flow));

        _sessionIssuer
            .Setup(x => x.LogoutChainAsync(
                flow.Tenant,
                Chain,
                Now,
                Ct))
            .ReturnsAsync(true);

        var result = await _sut.LogoutAsync(
            flow,
            RawToken,
            Ct);

        Assert.True(result);

        _sessionIssuer.Verify(
            x => x.LogoutChainAsync(
                flow.Tenant,
                Chain,
                Now,
                Ct),
            Times.Once);

        _storeFactory.VerifyNoOtherCalls();
    }
}
