using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Security;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Security;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server.Security;

public sealed class AuthenticationLockoutServiceTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 14, 10, 0, 0, TimeSpan.Zero);

    private readonly UserKey _actor = UserKey.New();
    private readonly UserKey _target = UserKey.New();

    private readonly Mock<IAuthenticationSecurityManager> _security =
        new(MockBehavior.Strict);

    private readonly Mock<IUserRuntimeStateProvider> _users =
        new(MockBehavior.Strict);

    private readonly Mock<IAccessOrchestrator> _access =
        new(MockBehavior.Strict);

    private AuthenticationLockoutService CreateService(IAuthenticationSecurityManager? manager = null, UAuthEvents? events = null)
    {
        _access.Setup(x => x.ExecuteAsync(
                It.IsAny<AccessContext>(),
                It.IsAny<AccessCommand<AuthenticationLockoutInfo>>(),
                It.IsAny<CancellationToken>()))
            .Returns<AccessContext,
                AccessCommand<AuthenticationLockoutInfo>,
                CancellationToken>(
                (_, command, ct) => command.ExecuteAsync(ct));

        _access.Setup(x => x.ExecuteAsync(
                It.IsAny<AccessContext>(),
                It.IsAny<AccessCommand<AuthenticationLockoutService.UnlockExecution>>(),
                It.IsAny<CancellationToken>()))
            .Returns<AccessContext,
                AccessCommand<AuthenticationLockoutService.UnlockExecution>,
                CancellationToken>(
                (_, command, ct) => command.ExecuteAsync(ct));

        _users.Setup(x => x.GetAsync(
                It.IsAny<TenantKey>(),
                _target,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UserRuntimeRecord
            {
                UserKey = _target,
                Exists = true,
                IsActive = true,
                CanAuthenticate = true
            });

        return new AuthenticationLockoutService(
            manager ?? _security.Object,
            _users.Object,
            _access.Object,
            UAuthEventDispatcherTests.CreateOptionsDispatcher(events ?? new UAuthEvents()),
            new TestClock(Now));
    }

    private AccessContext Context(string action) =>
        TestAccessContext.ForTargetUser(
            _actor, _target, action);

    private static AuthenticationSecurityState LockedAccount(
        TenantKey tenant, UserKey user) =>
        AuthenticationSecurityState.CreateAccount(tenant, user)
            .RegisterFailure(
                Now, 1,
                TimeSpan.FromMinutes(15),
                TimeSpan.FromMinutes(15));

    private static AuthenticationSecurityState LockedPassword(
        TenantKey tenant, UserKey user) =>
        AuthenticationSecurityState.CreateFactor(
                tenant, user, CredentialType.Password)
            .RegisterFailure(
                Now, 1,
                TimeSpan.FromMinutes(15),
                TimeSpan.FromMinutes(15));

    [Theory]
    [InlineData(AuthenticationSecurityScope.Account, null, false)]
    [InlineData(AuthenticationSecurityScope.Factor, CredentialType.Password, false)]
    [InlineData(AuthenticationSecurityScope.Factor, CredentialType.Password, true)]
    public async Task Explicit_unlock_observes_only_a_cleared_active_lock(
        AuthenticationSecurityScope scope, CredentialType? type, bool expired)
    {
        var context = Context(UAuthActions.Authentication.UnlockAdmin);
        var state = scope == AuthenticationSecurityScope.Account
            ? LockedAccount(context.ResourceTenant, _target)
            : LockedPassword(context.ResourceTenant, _target);
        if (expired)
        {
            state = state.LockUntil(Now.AddMinutes(-1), overwriteIfShorter: true);
        }

        var store = new Mock<IAuthenticationSecurityStateStore>(MockBehavior.Strict);
        store.Setup(service => service.GetAsync(_target, scope, type, It.IsAny<CancellationToken>()))
            .ReturnsAsync(() => state);
        store.Setup(service => service.UpdateAsync(It.IsAny<AuthenticationSecurityState>(), It.IsAny<long>(),
                It.IsAny<CancellationToken>()))
            .Callback<AuthenticationSecurityState, long, CancellationToken>((updated, version, _) =>
            {
                Assert.Equal(state.SecurityVersion, version);
                state = updated;
            })
            .Returns(Task.CompletedTask);
        var factory = new Mock<IAuthenticationSecurityStateStoreFactory>(MockBehavior.Strict);
        factory.Setup(service => service.Create(context.ResourceTenant)).Returns(store.Object);
        var observed = new List<AccountUnlockedContext>();
        var events = new UAuthEvents();
        events.On<AccountUnlockedContext>(observation =>
        {
            observed.Add(observation);
            return Task.CompletedTask;
        });
        var sut = CreateService(new AuthenticationSecurityManager(factory.Object), events);
        var request = new UnlockAuthenticationRequest(scope, type);
        var ct = TestContext.Current.CancellationToken;

        var result = await sut.UnlockAsync(context, request, ct);
        await sut.UnlockAsync(context, request, ct);

        Assert.False(result.State.IsLocked);
        Assert.Null(state.LockedUntil);
        if (expired)
        {
            Assert.Empty(observed);
        }
        else
        {
            var occurrence = Assert.Single(observed);
            Assert.Equal(context.ResourceTenant, occurrence.Tenant);
            Assert.Equal(_target, occurrence.SubjectUserKey);
            Assert.Equal(scope, occurrence.Scope);
            Assert.Equal(type, occurrence.CredentialType);
            Assert.Equal(Now, occurrence.Metadata.OccurredAt);
        }
    }

    [Fact]
    public async Task UnlockAsync_Account_UsesOnlyAccountMutation()
    {
        var sut = CreateService();
        var context = Context(UAuthActions.Authentication.UnlockAdmin);
        var locked = LockedAccount(context.ResourceTenant, _target);

        _security.Setup(x => x.GetOrCreateAccountAsync(
                context.ResourceTenant, _target,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(locked);

        _security.Setup(x => x.MutateAccountAsync(
                context.ResourceTenant, _target,
                It.IsAny<Func<AuthenticationSecurityState,
                    AuthenticationSecurityState>>(),
                It.IsAny<CancellationToken>()))
            .Returns<TenantKey, UserKey,
                Func<AuthenticationSecurityState, AuthenticationSecurityState>,
                CancellationToken>(
                (_, _, mutate, _) => Task.FromResult(mutate(locked)));

        var result = await sut.UnlockAsync(
            context,
            new UnlockAuthenticationRequest(
                AuthenticationSecurityScope.Account),
            TestContext.Current.CancellationToken);

        result.State.IsLocked.Should().BeFalse();
        result.State.FailedAttempts.Should().Be(0);

        _security.Verify(x => x.MutateFactorAsync(
            It.IsAny<TenantKey>(),
            It.IsAny<UserKey>(),
            It.IsAny<CredentialType>(),
            It.IsAny<Func<AuthenticationSecurityState,
                AuthenticationSecurityState>>(),
            It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task UnlockAsync_PasswordFactor_DoesNotMutateAccount()
    {
        var sut = CreateService();
        var context = Context(UAuthActions.Authentication.UnlockAdmin);
        var locked = LockedPassword(context.ResourceTenant, _target);

        _security.Setup(x => x.GetOrCreateFactorAsync(
                context.ResourceTenant,
                _target, CredentialType.Password,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(locked);

        _security.Setup(x => x.MutateFactorAsync(
                context.ResourceTenant,
                _target, CredentialType.Password,
                It.IsAny<Func<AuthenticationSecurityState,
                    AuthenticationSecurityState>>(),
                It.IsAny<CancellationToken>()))
            .Returns<TenantKey, UserKey, CredentialType,
                Func<AuthenticationSecurityState, AuthenticationSecurityState>,
                CancellationToken>(
                (_, _, _, mutate, _) =>
                    Task.FromResult(mutate(locked)));

        var result = await sut.UnlockAsync(
            context,
            new UnlockAuthenticationRequest(
                AuthenticationSecurityScope.Factor,
                CredentialType.Password),
            TestContext.Current.CancellationToken);

        result.State.IsLocked.Should().BeFalse();
        result.State.CredentialType.Should()
            .Be(CredentialType.Password);

        _security.Verify(x => x.MutateAccountAsync(
            It.IsAny<TenantKey>(),
            It.IsAny<UserKey>(),
            It.IsAny<Func<AuthenticationSecurityState,
                AuthenticationSecurityState>>(),
            It.IsAny<CancellationToken>()), Times.Never);
    }

    [Theory]
    [InlineData(AuthenticationSecurityScope.Account,
        CredentialType.Password)]
    [InlineData(AuthenticationSecurityScope.Factor, null)]
    [InlineData((AuthenticationSecurityScope)99, null)]
    public async Task UnlockAsync_InvalidScope_RejectsBeforeMutation(
        AuthenticationSecurityScope scope,
        CredentialType? type)
    {
        var sut = CreateService();
        var context = Context(UAuthActions.Authentication.UnlockAdmin);

        var act = () => sut.UnlockAsync(
            context,
            new UnlockAuthenticationRequest(scope, type));

        await act.Should()
            .ThrowAsync<UAuthValidationException>();

        _security.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task UnlockAsync_DeletedUser_IsRejected()
    {
        var sut = CreateService();
        var context = Context(UAuthActions.Authentication.UnlockAdmin);

        _users.Setup(x => x.GetAsync(
                context.ResourceTenant,
                _target,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UserRuntimeRecord
            {
                UserKey = _target,
                Exists = true,
                IsDeleted = true
            });

        var act = () => sut.UnlockAsync(
            context,
            new UnlockAuthenticationRequest(
                AuthenticationSecurityScope.Account));

        await act.Should()
            .ThrowAsync<UAuthNotFoundException>();

        _security.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetAsync_ReturnsLockoutWithoutResetSecrets()
    {
        var sut = CreateService();
        var context = Context(
            UAuthActions.Authentication.GetLockoutAdmin);

        var state = LockedPassword(
                context.ResourceTenant, _target)
            .BeginReset(
                "secret-token-hash",
                Now, TimeSpan.FromMinutes(10));

        _security.Setup(x => x.GetOrCreateFactorAsync(
                context.ResourceTenant,
                _target, CredentialType.Password,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(state);

        var result = await sut.GetAsync(
            context,
            new LockoutQueryRequest(
                AuthenticationSecurityScope.Factor,
                CredentialType.Password),
            TestContext.Current.CancellationToken);

        result.FailedAttempts.Should().Be(1);
        result.CredentialType.Should()
            .Be(CredentialType.Password);

        typeof(AuthenticationLockoutInfo)
            .GetProperties()
            .Select(x => x.Name)
            .Should().NotContain("ResetTokenHash");
    }
}
