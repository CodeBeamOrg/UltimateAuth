using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.Services;
using CodeBeam.UltimateAuth.InMemory;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;
using CodeBeam.UltimateAuth.Tests.Unit.Server;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using CodeBeam.UltimateAuth.Users;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.InMemory;
using CodeBeam.UltimateAuth.Users.Reference;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;
using static CodeBeam.UltimateAuth.Core.Defaults.UAuthActions;

namespace CodeBeam.UltimateAuth.Tests.Unit.Users;

public sealed class UserApplicationServiceTests
{
    private static readonly DateTimeOffset Now = new(2026, 9, 21, 12, 0, 0, TimeSpan.Zero);

    // ============================================================
    // Create
    // ============================================================

    [Fact]
    public async Task CreateUserAsync_WhenValidationFails_ThrowsAndDoesNotPersist()
    {
        var f = CreateFixture();
        var context = CreateContext();
        var request = CreateUserRequest();

        f.UserCreateValidator
            .Setup(x => x.ValidateAsync(
                context,
                request,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                UserCreateValidatorResult.Failed(
                    new[]
                    {
                        new UAuthValidationError("identifier_required")
                    }));

        var act = () => f.Sut.CreateUserAsync(context, request);

        await act.Should()
            .ThrowAsync<UAuthValidationException>();

        f.LifecycleStore.Verify(
            x => x.AddAsync(
                It.IsAny<UserLifecycle>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.ProfileStore.Verify(
            x => x.AddAsync(
                It.IsAny<UserProfile>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.IdentifierStore.Verify(
            x => x.AddAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task CreateUserAsync_WhenValid_CreatesLifecycleAndDefaultProfile()
    {
        var f = CreateFixture();
        var context = CreateContext();

        var request = CreateUserRequest();

        SetupValidCreate(f, context, request);

        UserLifecycle? capturedLifecycle = null;
        UserProfile? capturedProfile = null;

        f.LifecycleStore
            .Setup(x => x.AddAsync(
                It.IsAny<UserLifecycle>(),
                It.IsAny<CancellationToken>()))
            .Callback<UserLifecycle, CancellationToken>(
                (x, _) => capturedLifecycle = x)
            .Returns(Task.CompletedTask);

        f.ProfileStore
            .Setup(x => x.AddAsync(
                It.IsAny<UserProfile>(),
                It.IsAny<CancellationToken>()))
            .Callback<UserProfile, CancellationToken>(
                (x, _) => capturedProfile = x)
            .Returns(Task.CompletedTask);

        SetupIdentifierPersistence(f);

        var result = await f.Sut.CreateUserAsync(
            context,
            request, ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();
        f.Clock.VerifyGet(x => x.UtcNow, Times.Once);

        capturedLifecycle.Should().NotBeNull();
        capturedLifecycle!.Tenant.Should().Be(context.ResourceTenant);
        capturedLifecycle.CreatedAt.Should().Be(Now);

        capturedProfile.Should().NotBeNull();
        capturedProfile!.Tenant.Should().Be(context.ResourceTenant);
        capturedProfile.ProfileKey.Should().Be(ProfileKey.Default);
        capturedProfile.UserKey.Should().Be(capturedLifecycle.UserKey);
    }

    [Fact]
    public async Task CreateUserAsync_CreatesConfiguredIdentifiersForSameUser()
    {
        var f = CreateFixture();
        var context = CreateContext();

        var request = new CreateUserRequest
        {
            UserName = "alice",
            Email = "alice@example.com",
            Phone = "+905551112233"
        };

        SetupValidCreate(f, context, request);

        f.LifecycleStore
            .Setup(x => x.AddAsync(
                It.IsAny<UserLifecycle>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        f.ProfileStore
            .Setup(x => x.AddAsync(
                It.IsAny<UserProfile>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var identifiers = new List<UserIdentifier>();

        f.IdentifierStore
            .Setup(x => x.AddAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<CancellationToken>()))
            .Callback<UserIdentifier, CancellationToken>(
                (x, _) => identifiers.Add(x))
            .Returns(Task.CompletedTask);

        var result = await f.Sut.CreateUserAsync(
            context,
            request, ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();

        identifiers.Should().HaveCount(3);

        identifiers
            .Select(x => x.Type)
            .Should()
            .BeEquivalentTo(new[]
            {
                UserIdentifierType.Username,
                UserIdentifierType.Email,
                UserIdentifierType.Phone
            });

        identifiers
            .Select(x => x.UserKey)
            .Distinct()
            .Should()
            .ContainSingle();
    }

    [Fact]
    public async Task CreateUserAsync_InvokesLifecycleIntegrations()
    {
        var integration =
            new Mock<IUserLifecycleIntegration>(MockBehavior.Strict);

        var f = CreateFixture(integration.Object);
        var context = CreateContext();
        var request = CreateUserRequest();

        SetupValidCreate(f, context, request);
        SetupSuccessfulCreatePersistence(f);

        integration
            .Setup(x => x.OnUserCreatedAsync(
                context.ResourceTenant,
                It.IsAny<UserKey>(),
                request,
                applicationProfile: UAuthApplicationProfile.NotSpecified,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await f.Sut.CreateUserAsync(context, request, ct: TestContext.Current.CancellationToken);

        integration.Verify(x => x.OnUserCreatedAsync(
            context.ResourceTenant,
            It.IsAny<UserKey>(),
            request,
            applicationProfile: UAuthApplicationProfile.NotSpecified,
            It.IsAny<CancellationToken>()),
            Times.Once);
    }

    // ============================================================
    // Change status
    // ============================================================

    [Fact]
    public async Task ChangeUserStatusAsync_WhenUserDoesNotExist_ThrowsNotFound()
    {
        var f = CreateFixture();
        var user = UserKey.New();
        var context = CreateContext(targetUserKey: user);

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                It.IsAny<UserLifecycleKey>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((UserLifecycle?)null);

        var request = new ChangeUserStatusAdminRequest
        {
            NewStatus = AdminAssignableUserStatus.Suspended
        };

        var act = () => f.Sut.ChangeUserStatusAsync(
            context,
            request);

        await act.Should()
            .ThrowAsync<UAuthNotFoundException>();

        f.LifecycleStore.Verify(
            x => x.SaveAsync(
                It.IsAny<UserLifecycle>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task ChangeUserStatusAsync_Self_AllowsActiveToSelfSuspended()
    {
        var f = CreateFixture();

        var user = UserKey.New();

        var context = CreateContext(
            actorUserKey: user,
            targetUserKey: user,
            action: UAuthActions.Users.ChangeStatusSelf);

        var lifecycle = UserLifecycle.Create(
            context.ResourceTenant,
            user,
            Now.AddDays(-1));

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                It.IsAny<UserLifecycleKey>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(lifecycle);

        f.LifecycleStore
            .Setup(x => x.SaveAsync(
                It.IsAny<UserLifecycle>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var request = new ChangeUserStatusSelfRequest
        {
            NewStatus = SelfAssignableUserStatus.SelfSuspended
        };

        await f.Sut.ChangeUserStatusAsync(
            context,
            request, ct: TestContext.Current.CancellationToken);

        lifecycle.Status.Should().Be(UserStatus.SelfSuspended);

        f.LifecycleStore.Verify(x => x.SaveAsync(
            lifecycle,
            It.IsAny<long>(),
            It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task ChangeUserStatusAsync_Self_WhenTransitionNotAllowed_ThrowsConflict()
    {
        var f = CreateFixture();

        var user = UserKey.New();

        var context = CreateContext(
            actorUserKey: user,
            targetUserKey: user,
            action: UAuthActions.Users.ChangeStatusSelf);

        var lifecycle = UserLifecycle.Create(
            context.ResourceTenant,
            user,
            Now.AddDays(-1));

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                It.IsAny<UserLifecycleKey>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(lifecycle);

        // Active -> Active is explicitly not a valid self transition.
        var request = new ChangeUserStatusSelfRequest
        {
            NewStatus = SelfAssignableUserStatus.Active
        };

        var act = () => f.Sut.ChangeUserStatusAsync(
            context,
            request);

        await act.Should()
            .ThrowAsync<UAuthConflictException>();

        f.LifecycleStore.Verify(
            x => x.SaveAsync(
                It.IsAny<UserLifecycle>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    // ============================================================
    // Delete self
    // ============================================================

    [Fact]
    public async Task DeleteMeAsync_WhenUserDoesNotExist_ThrowsNotFound()
    {
        var f = CreateFixture();

        var user = UserKey.New();

        var context = CreateContext(
            actorUserKey: user,
            targetUserKey: user,
            action: UAuthActions.Users.DeleteSelf);

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                It.IsAny<UserLifecycleKey>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((UserLifecycle?)null);

        var act = () => f.Sut.DeleteMeAsync(context);

        await act.Should()
            .ThrowAsync<UAuthNotFoundException>();

        f.SessionStore.Verify(
            x => x.RevokeAllChainsAsync(
                It.IsAny<UserKey>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task DeleteMeAsync_SoftDeletesLifecycle_AndRevokesAuthenticationData()
    {
        var observed = new List<IAuthEventContext>();
        var f = CreateFixtureWithOptions(options => CaptureEvents(options, observed));

        var user = UserKey.New();

        var context = CreateContext(
            actorUserKey: user,
            targetUserKey: user,
            action: UAuthActions.Users.DeleteSelf);

        var lifecycle = UserLifecycle.Create(
            context.ResourceTenant,
            user,
            Now.AddDays(-10));

        var key = new UserLifecycleKey(
            context.ResourceTenant,
            user);

        SetupDeleteSelfPersistence(
            f,
            user,
            lifecycle);

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.DeleteMeAsync(context, ct);
        Assert.Equal(context.GetTargetUserKey(), Assert.IsType<AccountDeletedContext>(Assert.Single(observed)).SubjectUserKey);

        f.LifecycleStore.Verify(x => x.DeleteAsync(
            key,
            lifecycle.Version,
            Now,
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.SessionStore.Verify(x => x.RevokeRootCascadeAsync(
            user,
            Now,
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.RefreshTokenStore.Verify(x => x.RevokeAllForUserAsync(
            user,
            Now,
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.Atomic.Verify(x => x.ExecuteAsync(
            It.IsAny<Func<CancellationToken, Task<(UserDeleteResult, UserKey?)>>>(),
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.SessionStore.Verify(x => x.ExecuteAsync(
            It.IsAny<Func<CancellationToken, Task>>(),
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.RefreshTokenStore.Verify(x => x.ExecuteAsync(
            It.IsAny<Func<CancellationToken, Task>>(),
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.IdentifierStore.VerifyNoOtherCalls();
        f.ProfileStore.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task DeleteMeAsync_InvokesLifecycleIntegration()
    {
        var integration =
            new Mock<IUserLifecycleIntegration>(MockBehavior.Strict);

        var f = CreateFixture(integration.Object);

        var user = UserKey.New();

        var context = CreateContext(
            actorUserKey: user,
            targetUserKey: user,
            action: UAuthActions.Users.DeleteSelf);

        var lifecycle = UserLifecycle.Create(
            context.ResourceTenant,
            user,
            Now.AddDays(-1));

        SetupDeleteSelfPersistence(
            f,
            user,
            lifecycle);

        integration
            .Setup(x => x.OnUserDeletedAsync(
                context.ResourceTenant,
                user,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await f.Sut.DeleteMeAsync(
            context,
            TestContext.Current.CancellationToken);

        integration.Verify(x => x.OnUserDeletedAsync(
            context.ResourceTenant,
            user,
            It.IsAny<CancellationToken>()),
            Times.Once);

        integration.VerifyNoOtherCalls();
    }

    // ============================================================
    // Delete admin
    // ============================================================

    [Fact]
    public async Task DeleteUserAsync_SoftDeletesLifecycleWithinAtomicExecution()
    {
        var f = CreateFixture();

        var actor = UserKey.New();
        var target = UserKey.New();

        var context = CreateContext(
            actorUserKey: actor,
            targetUserKey: target,
            action: UAuthActions.Users.DeleteAdmin);

        var lifecycle = UserLifecycle.Create(
            context.ResourceTenant,
            target,
            Now.AddDays(-1));

        SetupDeletePersistence(f, target, lifecycle);

        var result = await f.Sut.DeleteUserAsync(
            context,
            TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();

        f.LifecycleStore.Verify(
            x => x.DeleteAsync(
                new UserLifecycleKey(
                    context.ResourceTenant,
                    target),
                lifecycle.Version,
                Now,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.LifecycleStore.Verify(
            x => x.PurgeAsync(
                It.IsAny<UserLifecycleKey>(),
                It.IsAny<long>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.Atomic.Verify(
            x => x.ExecuteAsync<(UserDeleteResult, UserKey?)>(
                It.IsAny<Func<CancellationToken, Task<(UserDeleteResult, UserKey?)>>>(),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task DeleteMeAsync_WhenSessionRevocationFails_PropagatesFailure()
    {
        var observed = new List<IAuthEventContext>();
        var f = CreateFixtureWithOptions(options => CaptureEvents(options, observed));

        var user = UserKey.New();

        var context = CreateContext(
            actorUserKey: user,
            targetUserKey: user,
            action: UAuthActions.Users.DeleteSelf);

        var lifecycle = UserLifecycle.Create(
            context.ResourceTenant,
            user,
            Now.AddDays(-1));

        SetupDeleteSelfPersistence(
            f,
            user,
            lifecycle);

        f.SessionStore
            .Setup(x => x.RevokeRootCascadeAsync(
                user,
                Now,
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException(
                "Simulated session revocation failure"));

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.DeleteMeAsync(context, ct);

        await act.Should()
            .ThrowAsync<InvalidOperationException>()
            .WithMessage("Simulated session revocation failure");
        Assert.Empty(observed);

        f.Atomic.Verify(x => x.ExecuteAsync(
            It.IsAny<Func<CancellationToken, Task<(UserDeleteResult, UserKey?)>>>(),
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.SessionStore.Verify(x => x.ExecuteAsync(
            It.IsAny<Func<CancellationToken, Task>>(),
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.SessionStore.Verify(x => x.RevokeRootCascadeAsync(
            user,
            Now,
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.RefreshTokenStore.Verify(x => x.RevokeAllForUserAsync(
            It.IsAny<UserKey>(),
            It.IsAny<DateTimeOffset>(),
            It.IsAny<CancellationToken>()),
            Times.Never);

        f.RefreshTokenStore.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task DeleteUserAsync_WhenSessionRevocationFails_PropagatesFailure()
    {
        var f = CreateFixture();

        var actor = UserKey.New();
        var target = UserKey.New();

        var context = CreateContext(
            actorUserKey: actor,
            targetUserKey: target,
            action: UAuthActions.Users.DeleteAdmin);

        var lifecycle = UserLifecycle.Create(
            context.ResourceTenant,
            target,
            Now.AddDays(-1));

        SetupDeletePersistence(f, target, lifecycle);

        f.SessionStore
            .Setup(x => x.RevokeRootCascadeAsync(
                target,
                Now,
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException(
                "Simulated session revocation failure"));

        var act = () => f.Sut.DeleteUserAsync(
            context,
            TestContext.Current.CancellationToken);

        await act.Should()
            .ThrowAsync<InvalidOperationException>()
            .WithMessage("Simulated session revocation failure");

        f.Atomic.Verify(
            x => x.ExecuteAsync<(UserDeleteResult, UserKey?)>(
                It.IsAny<Func<CancellationToken, Task<(UserDeleteResult, UserKey?)>>>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.SessionStore.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.SessionStore.Verify(
            x => x.RevokeRootCascadeAsync(
                target,
                Now,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.RefreshTokenStore.VerifyNoOtherCalls();
    }

    // ============================================================
    // Identifiers - security / ownership
    // ============================================================

    [Fact]
    public async Task UpdateUserIdentifierAsync_WhenIdentifierDoesNotExist_ThrowsNotFound()
    {
        var f = CreateFixture();
        var context = CreateContext();
        var id = Guid.NewGuid();

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((UserIdentifier?)null);

        var request = new UpdateUserIdentifierRequest
        {
            Id = id,
            NewValue = "new@example.com"
        };

        var act = () => f.Sut.UpdateUserIdentifierAsync(
            context,
            request);

        await act.Should()
            .ThrowAsync<UAuthIdentifierNotFoundException>();

        f.IdentifierStore.Verify(
            x => x.SaveAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task SetPrimaryUserIdentifierAsync_WhenIdentifierDoesNotExist_ThrowsNotFound()
    {
        var f = CreateFixture();
        var context = CreateContext();
        var id = Guid.NewGuid();

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((UserIdentifier?)null);

        var request = new SetPrimaryUserIdentifierRequest
        {
            Id = id
        };

        var act = () => f.Sut.SetPrimaryUserIdentifierAsync(
            context,
            request);

        await act.Should()
            .ThrowAsync<UAuthIdentifierNotFoundException>();

        f.IdentifierStore.Verify(
            x => x.SaveAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task UnsetPrimaryUserIdentifierAsync_WhenIdentifierDoesNotExist_ThrowsNotFound()
    {
        var f = CreateFixture();
        var context = CreateContext();
        var id = Guid.NewGuid();

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((UserIdentifier?)null);

        var request = new UnsetPrimaryUserIdentifierRequest
        {
            Id = id
        };

        var act = () => f.Sut.UnsetPrimaryUserIdentifierAsync(
            context,
            request);

        await act.Should()
            .ThrowAsync<UAuthIdentifierNotFoundException>();
    }

    [Fact]
    public async Task VerifyUserIdentifierAsync_WhenIdentifierDoesNotExist_ThrowsNotFound()
    {
        var f = CreateFixture();
        var context = CreateContext();
        var id = Guid.NewGuid();

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((UserIdentifier?)null);

        var request = new VerifyUserIdentifierRequest
        {
            Id = id
        };

        var act = () => f.Sut.VerifyUserIdentifierAsync(
            context,
            request);

        await act.Should()
            .ThrowAsync<UAuthIdentifierNotFoundException>();

        f.IdentifierStore.Verify(
            x => x.SaveAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task DeleteUserIdentifierAsync_WhenIdentifierDoesNotExist_ThrowsNotFound()
    {
        var f = CreateFixture();
        var context = CreateContext();
        var id = Guid.NewGuid();

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((UserIdentifier?)null);

        var request = new DeleteUserIdentifierRequest
        {
            Id = id
        };

        var act = () => f.Sut.DeleteUserIdentifierAsync(
            context,
            request);

        await act.Should()
            .ThrowAsync<UAuthIdentifierNotFoundException>();
    }

    // ============================================================
    // Identifiers - UnsetPrimary invariants
    // ============================================================

    [Fact]
    public async Task UnsetPrimaryUserIdentifierAsync_WhenAlreadyNotPrimary_ThrowsValidation()
    {
        var f = CreateFixture();
        var context = CreateContext();

        var identifier = CreateIdentifier(
            context.GetTargetUserKey(),
            isPrimary: false,
            isVerified: true);

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                identifier.Id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(identifier);

        var request = new UnsetPrimaryUserIdentifierRequest
        {
            Id = identifier.Id
        };

        var act = () => f.Sut.UnsetPrimaryUserIdentifierAsync(
            context,
            request);

        await act.Should()
            .ThrowAsync<UAuthIdentifierValidationException>()
            .WithMessage("*identifier_already_not_primary*");

        f.IdentifierStore.Verify(
            x => x.SaveAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task UnsetPrimaryUserIdentifierAsync_WhenItIsLastLoginPrimary_ThrowsConflict()
    {
        var f = CreateFixture();
        var context = CreateContext();

        var identifier = CreateIdentifier(
            context.GetTargetUserKey(),
            type: UserIdentifierType.Username,
            isPrimary: true,
            isVerified: true);

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                identifier.Id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(identifier);

        f.IdentifierStore
            .Setup(x => x.GetByUserAsync(
                identifier.UserKey,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { identifier });

        var request = new UnsetPrimaryUserIdentifierRequest
        {
            Id = identifier.Id
        };

        var act = () => f.Sut.UnsetPrimaryUserIdentifierAsync(
            context,
            request);

        await act.Should()
            .ThrowAsync<UAuthIdentifierConflictException>()
            .WithMessage("*cannot_unset_last_login_identifier*");

        f.IdentifierStore.Verify(
            x => x.SaveAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }


    // ============================================================
    // Identifiers - Verify
    // ============================================================

    [Fact]
    public async Task VerifyUserIdentifierAsync_WhenIdentifierExists_MarksVerifiedAndSaves()
    {
        var f = CreateFixture();
        var context = CreateContext();

        var identifier = CreateIdentifier(
            context.GetTargetUserKey(),
            isVerified: false,
            version: 7);

        var expectedVersion = identifier.Version;

        const string proof = "valid-test-proof";

        f.IdentifierVerifier
            .Setup(x => x.VerifyAsync(
                It.Is<UserIdentifierVerificationContext>(c =>
                    c.Tenant == context.ResourceTenant &&
                    c.UserKey == identifier.UserKey &&
                    c.IdentifierId == identifier.Id &&
                    c.Type == identifier.Type &&
                    c.Value == identifier.Value &&
                    c.Proof == proof),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                identifier.Id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(identifier);

        f.IdentifierStore
            .Setup(x => x.SaveAsync(
                identifier,
                expectedVersion,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await f.Sut.VerifyUserIdentifierAsync(
            context,
            new VerifyUserIdentifierRequest
            {
                Id = identifier.Id,
                Proof = proof
            }, ct: TestContext.Current.CancellationToken);

        identifier.IsVerified.Should().BeTrue();
        identifier.VerifiedAt.Should().Be(Now);
        identifier.UpdatedAt.Should().Be(Now);

        f.IdentifierStore.Verify(x => x.SaveAsync(
            identifier,
            expectedVersion,
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.IdentifierVerifier.Verify(x => x.VerifyAsync(
            It.IsAny<UserIdentifierVerificationContext>(),
            It.IsAny<CancellationToken>()),
            Times.Once);
    }

    // ============================================================
    // Identifiers - Delete invariants
    // ============================================================

    [Fact]
    public async Task DeleteUserIdentifierAsync_WhenIdentifierIsPrimary_ThrowsValidation()
    {
        var f = CreateFixture();
        var context = CreateContext();

        var identifier = CreateIdentifier(
            context.GetTargetUserKey(),
            isPrimary: true,
            isVerified: true);

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                identifier.Id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(identifier);

        f.IdentifierStore
            .Setup(x => x.GetByUserAsync(
                identifier.UserKey,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { identifier });

        var act = () => f.Sut.DeleteUserIdentifierAsync(
            context,
            new DeleteUserIdentifierRequest
            {
                Id = identifier.Id
            });

        await act.Should()
            .ThrowAsync<UAuthIdentifierValidationException>()
            .WithMessage("*cannot_delete_primary_identifier*");

        f.IdentifierStore.Verify(
            x => x.SaveAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.IdentifierStore.Verify(
            x => x.DeleteAsync(
                It.IsAny<Guid>(),
                It.IsAny<long>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task DeleteUserIdentifierAsync_WhenItIsLastLoginIdentifier_ThrowsConflict()
    {
        var f = CreateFixture();
        var context = CreateContext();

        var identifier = CreateIdentifier(
            context.GetTargetUserKey(),
            type: UserIdentifierType.Email,
            isPrimary: false,
            isVerified: true);

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                identifier.Id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(identifier);

        f.IdentifierStore
            .Setup(x => x.GetByUserAsync(
                identifier.UserKey,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { identifier });

        var act = () => f.Sut.DeleteUserIdentifierAsync(
            context,
            new DeleteUserIdentifierRequest
            {
                Id = identifier.Id
            });

        await act.Should()
            .ThrowAsync<UAuthIdentifierConflictException>()
            .WithMessage("*cannot_delete_last_login_identifier*");

        f.IdentifierStore.Verify(
            x => x.SaveAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task DeleteUserIdentifierAsync_WhenValid_SoftDeletesUsingStore()
    {
        var f = CreateFixture();
        var context = CreateContext();

        var target = CreateIdentifier(
            context.GetTargetUserKey(),
            type: UserIdentifierType.Email,
            isPrimary: false,
            isVerified: true);

        var remaining = CreateIdentifier(
            context.GetTargetUserKey(),
            type: UserIdentifierType.Username,
            isPrimary: true,
            isVerified: true);

        var expectedVersion = target.Version;

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                target.Id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(target);

        f.IdentifierStore
            .Setup(x => x.GetByUserAsync(
                target.UserKey,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { target, remaining });

        f.IdentifierStore
            .Setup(x => x.DeleteAsync(
                target.Id,
                expectedVersion,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await f.Sut.DeleteUserIdentifierAsync(
            context,
            new DeleteUserIdentifierRequest
            {
                Id = target.Id
            },
            TestContext.Current.CancellationToken);

        f.IdentifierStore.Verify(x => x.DeleteAsync(
            target.Id,
            expectedVersion,
            Now,
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.IdentifierStore.Verify(x => x.SaveAsync(
            It.IsAny<UserIdentifier>(),
            It.IsAny<long>(),
            It.IsAny<CancellationToken>()),
            Times.Never);

        f.IdentifierStore.Verify(x => x.PurgeAsync(
            It.IsAny<Guid>(),
            It.IsAny<long>(),
            It.IsAny<DateTimeOffset>(),
            It.IsAny<CancellationToken>()),
            Times.Never);

        target.IsDeleted.Should().BeFalse();
        target.DeletedAt.Should().BeNull();
        target.Version.Should().Be(expectedVersion);
    }

    [Fact]
    public async Task DeleteUserIdentifierAsync_HardDelete_UsesStoreDelete()
    {
        var f = CreateFixture();
        var context = CreateContext();

        var target = CreateIdentifier(
            context.GetTargetUserKey(),
            type: UserIdentifierType.Email,
            isPrimary: false,
            isVerified: true);

        var remaining = CreateIdentifier(
            context.GetTargetUserKey(),
            type: UserIdentifierType.Username,
            isPrimary: true,
            isVerified: true);

        var expectedVersion = target.Version;

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                target.Id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(target);

        f.IdentifierStore
            .Setup(x => x.GetByUserAsync(
                target.UserKey,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { target, remaining });

        f.IdentifierStore
            .Setup(x => x.DeleteAsync(
                target.Id,
                expectedVersion,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await f.Sut.DeleteUserIdentifierAsync(
            context,
            new DeleteUserIdentifierRequest
            {
                Id = target.Id
            }, ct: TestContext.Current.CancellationToken);

        f.IdentifierStore.Verify(x => x.DeleteAsync(
            target.Id,
            expectedVersion,
            Now,
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.IdentifierStore.Verify(
            x => x.SaveAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task UpdateUserIdentifierAsync_ValidatesNewValue_NotExistingValue()
    {
        var f = CreateFixture();
        var context = CreateContext();

        var identifier = CreateIdentifier(
            context.GetTargetUserKey(),
            type: UserIdentifierType.Email,
            value: "old@example.com",
            normalizedValue: "old@example.com",
            version: 4);

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                identifier.Id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(identifier);

        f.IdentifierStore
            .Setup(x => x.ExistsAsync(
                It.Is<IdentifierExistenceQuery>(q =>
                    q.Type == UserIdentifierType.Email &&
                    q.NormalizedValue == "new@example.com" &&
                    q.Scope == IdentifierExistenceScope.TenantAny &&
                    q.UserKey == null &&
                    q.ExcludeIdentifierId == identifier.Id),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UserIdentifierExistenceResult(
                Exists: false));

        f.IdentifierValidator
            .Setup(x => x.ValidateAsync(
                context,
                It.Is<UserIdentifierInfo>(x =>
                    x.Value == "new@example.com"),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(UserIdentifierValidationResult.Success());

        f.IdentifierNormalizer
            .Setup(x => x.Normalize(
                UserIdentifierType.Email,
                "new@example.com"))
            .Returns(new NormalizedIdentifier(
                "new@example.com",
                "new@example.com",
                true,
                null));

        f.IdentifierStore
            .Setup(x => x.GetAsync(
                UserIdentifierType.Email,
                "new@example.com",
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((UserIdentifier?)null);

        f.IdentifierStore
            .Setup(x => x.ExistsAsync(
                It.Is<IdentifierExistenceQuery>(q =>
                    q.Type == UserIdentifierType.Email &&
                    q.NormalizedValue == "new@example.com" &&
                    q.Scope == IdentifierExistenceScope.WithinUser &&
                    q.UserKey == identifier.UserKey &&
                    q.ExcludeIdentifierId == identifier.Id),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UserIdentifierExistenceResult(
                Exists: false));

        f.IdentifierStore
            .Setup(x => x.SaveAsync(
                identifier,
                4,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await f.Sut.UpdateUserIdentifierAsync(
            context,
            new UpdateUserIdentifierRequest
            {
                Id = identifier.Id,
                NewValue = "new@example.com"
            }, ct: TestContext.Current.CancellationToken);

        identifier.Value.Should().Be("new@example.com");
        identifier.NormalizedValue.Should().Be("new@example.com");

        f.IdentifierValidator.Verify(x => x.ValidateAsync(
            context,
            It.Is<UserIdentifierInfo>(i =>
                i.Value == "new@example.com"),
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.IdentifierStore.Verify(x => x.SaveAsync(
            identifier,
            4,
            It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task SetPrimaryUserIdentifierAsync_WhenValid_UsesStoreWithExpectedVersion()
    {
        var f = CreateFixture();
        var context = CreateContext();

        var identifier = CreateIdentifier(
            context.GetTargetUserKey(),
            isPrimary: false,
            isVerified: true,
            version: 5);

        var originalUpdatedAt = identifier.UpdatedAt;

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                identifier.Id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(identifier);

        f.IdentifierStore
            .Setup(x => x.SetPrimaryAsync(
                identifier.Id,
                5,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await f.Sut.SetPrimaryUserIdentifierAsync(
            context,
            new SetPrimaryUserIdentifierRequest
            {
                Id = identifier.Id
            },
            TestContext.Current.CancellationToken);

        f.IdentifierStore.Verify(x => x.SetPrimaryAsync(
            identifier.Id,
            5,
            Now,
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.IdentifierStore.Verify(x => x.SaveAsync(
            It.IsAny<UserIdentifier>(),
            It.IsAny<long>(),
            It.IsAny<CancellationToken>()),
            Times.Never);

        f.IdentifierStore.Verify(x => x.ExistsAsync(
            It.IsAny<IdentifierExistenceQuery>(),
            It.IsAny<CancellationToken>()),
            Times.Never);

        f.Atomic.Verify(x => x.ExecuteAsync(
            It.IsAny<Func<CancellationToken, Task>>(),
            It.IsAny<CancellationToken>()),
            Times.Once);

        identifier.IsPrimary.Should().BeFalse();
        identifier.UpdatedAt.Should().Be(originalUpdatedAt);
        identifier.Version.Should().Be(5);
    }

    [Fact]
    public async Task SetPrimaryUserIdentifierAsync_WhenAlreadyPrimary_ThrowsValidation()
    {
        var f = CreateFixture();
        var context = CreateContext();

        var identifier = CreateIdentifier(
            context.GetTargetUserKey(),
            isPrimary: true,
            isVerified: true);

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                identifier.Id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(identifier);

        var request = new SetPrimaryUserIdentifierRequest
        {
            Id = identifier.Id
        };

        var act = () => f.Sut.SetPrimaryUserIdentifierAsync(
            context,
            request);

        await act.Should()
            .ThrowAsync<UAuthIdentifierValidationException>()
            .WithMessage("*identifier_already_primary*");

        f.IdentifierStore.Verify(
            x => x.SaveAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task UnsetPrimaryUserIdentifierAsync_WhenValid_UnsetsPrimaryAndSavesExpectedVersion()
    {
        var f = CreateFixture();
        var context = CreateContext();

        var target = CreateIdentifier(
            context.GetTargetUserKey(),
            type: UserIdentifierType.Email,
            isPrimary: true,
            isVerified: true,
            version: 6);

        var remaining = CreateIdentifier(
            context.GetTargetUserKey(),
            type: UserIdentifierType.Username,
            isPrimary: true,
            isVerified: true);

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                target.Id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(target);

        f.IdentifierStore
            .Setup(x => x.GetByUserAsync(
                target.UserKey,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { target, remaining });

        f.IdentifierStore
            .Setup(x => x.SaveAsync(
                target,
                6,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await f.Sut.UnsetPrimaryUserIdentifierAsync(
            context,
            new UnsetPrimaryUserIdentifierRequest
            {
                Id = target.Id
            }, ct: TestContext.Current.CancellationToken);

        target.IsPrimary.Should().BeFalse();
        target.UpdatedAt.Should().Be(Now);

        f.IdentifierStore.Verify(x => x.SaveAsync(
            target,
            6,
            It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task DeleteUserAsync_RevokesSessionRootAndAllRefreshTokens()
    {
        var f = CreateFixture();

        var actor = UserKey.New();
        var target = UserKey.New();

        var context = CreateContext(
            actorUserKey: actor,
            targetUserKey: target,
            action: UAuthActions.Users.DeleteAdmin);

        var lifecycle = UserLifecycle.Create(
            context.ResourceTenant,
            target,
            Now.AddDays(-1));

        SetupDeletePersistence(f, target, lifecycle);

        var result = await f.Sut.DeleteUserAsync(
            context,
            TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();

        f.SessionStore.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.SessionStore.Verify(
            x => x.RevokeRootCascadeAsync(
                target,
                Now,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.RefreshTokenStore.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.RefreshTokenStore.Verify(
            x => x.RevokeAllForUserAsync(
                target,
                Now,
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task DeleteUserAsync_PreservesProfilesAndIdentifiers()
    {
        var f = CreateFixture();

        var actor = UserKey.New();
        var target = UserKey.New();

        var context = CreateContext(
            actorUserKey: actor,
            targetUserKey: target,
            action: UAuthActions.Users.DeleteAdmin);

        var lifecycle = UserLifecycle.Create(
            context.ResourceTenant,
            target,
            Now.AddDays(-1));

        SetupDeletePersistence(f, target, lifecycle);

        var result = await f.Sut.DeleteUserAsync(
            context,
            TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();

        f.LifecycleStore.Verify(
            x => x.DeleteAsync(
                new UserLifecycleKey(
                    context.ResourceTenant,
                    target),
                lifecycle.Version,
                Now,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.ProfileStore.VerifyNoOtherCalls();

        f.IdentifierStore.VerifyNoOtherCalls();

        f.AuthenticationSecurityStateStore.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetIdentifierAsync_WhenValueInvalid_ReturnsNullWithoutStoreAccess()
    {
        var f = CreateFixture();
        var context = CreateContext();

        f.IdentifierNormalizer
            .Setup(x => x.Normalize(UserIdentifierType.Email, "invalid"))
            .Returns(new NormalizedIdentifier(
                "invalid", "", false, "identifier_invalid"));

        var result = await f.Sut.GetIdentifierAsync(
            context, UserIdentifierType.Email, "invalid", ct: TestContext.Current.CancellationToken);

        result.Should().BeNull();

        f.IdentifierStore.Verify(
            x => x.GetAsync(
                It.IsAny<UserIdentifierType>(),
                It.IsAny<string>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task GetIdentifierAsync_WhenNotFound_ReturnsNull()
    {
        var f = CreateFixture();
        var context = CreateContext();

        f.IdentifierNormalizer
            .Setup(x => x.Normalize(
                UserIdentifierType.Email, "ALICE@EXAMPLE.COM"))
            .Returns(new NormalizedIdentifier(
                "ALICE@EXAMPLE.COM", "alice@example.com", true, null));

        f.IdentifierStore
            .Setup(x => x.GetAsync(
                UserIdentifierType.Email,
                "alice@example.com",
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((UserIdentifier?)null);

        var result = await f.Sut.GetIdentifierAsync(
            context, UserIdentifierType.Email, "ALICE@EXAMPLE.COM", ct: TestContext.Current.CancellationToken);

        result.Should().BeNull();

        f.IdentifierStore.Verify(x => x.GetAsync(
            UserIdentifierType.Email,
            "alice@example.com",
            It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task GetIdentifierAsync_WhenFound_ReturnsMappedIdentifier()
    {
        var f = CreateFixture();
        var context = CreateContext();

        var identifier = CreateIdentifier(
            context.GetTargetUserKey(),
            type: UserIdentifierType.Email,
            isPrimary: true,
            isVerified: true);

        f.IdentifierNormalizer
            .Setup(x => x.Normalize(
                UserIdentifierType.Email, "alice@example.com"))
            .Returns(new NormalizedIdentifier(
                "alice@example.com", "alice@example.com", true, null));

        f.IdentifierStore
            .Setup(x => x.GetAsync(
                UserIdentifierType.Email,
                "alice@example.com",
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(identifier);

        var result = await f.Sut.GetIdentifierAsync(
            context, UserIdentifierType.Email, "alice@example.com", ct: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.Id.Should().Be(identifier.Id);
        result.Type.Should().Be(identifier.Type);
        result.Value.Should().Be(identifier.Value);
        result.NormalizedValue.Should().Be(identifier.NormalizedValue);
    }

    [Fact]
    public async Task UserIdentifierExistsAsync_WhenValueInvalid_ReturnsFalseWithoutStoreAccess()
    {
        var f = CreateFixture();
        var context = CreateContext();

        f.IdentifierNormalizer
            .Setup(x => x.Normalize(UserIdentifierType.Email, "invalid"))
            .Returns(new NormalizedIdentifier(
                "invalid", "", false, "identifier_invalid"));

        var result = await f.Sut.UserIdentifierExistsAsync(
            context, UserIdentifierType.Email, "invalid", ct: TestContext.Current.CancellationToken);

        result.Should().BeFalse();

        f.IdentifierStore.Verify(
            x => x.ExistsAsync(
                It.IsAny<IdentifierExistenceQuery>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Theory]
    [InlineData(IdentifierExistenceScope.TenantPrimaryOnly)]
    [InlineData(IdentifierExistenceScope.TenantAny)]
    public async Task UserIdentifierExistsAsync_TenantScope_DoesNotPassUserKey(
        IdentifierExistenceScope scope)
    {
        var f = CreateFixture();
        var context = CreateContext();

        f.IdentifierNormalizer
            .Setup(x => x.Normalize(
                UserIdentifierType.Email, "ALICE@EXAMPLE.COM"))
            .Returns(new NormalizedIdentifier(
                "ALICE@EXAMPLE.COM", "alice@example.com", true, null));

        f.IdentifierStore
            .Setup(x => x.ExistsAsync(
                It.Is<IdentifierExistenceQuery>(q =>
                    q.Type == UserIdentifierType.Email &&
                    q.NormalizedValue == "alice@example.com" &&
                    q.Scope == scope &&
                    q.UserKey == null),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UserIdentifierExistenceResult(Exists: true));

        var result = await f.Sut.UserIdentifierExistsAsync(
            context,
            UserIdentifierType.Email,
            "ALICE@EXAMPLE.COM",
            scope, ct: TestContext.Current.CancellationToken);

        result.Should().BeTrue();

        f.IdentifierStore.Verify(x => x.ExistsAsync(
            It.IsAny<IdentifierExistenceQuery>(),
            It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task UserIdentifierExistsAsync_WithinUser_PassesTargetUserKey()
    {
        var f = CreateFixture();
        var target = UserKey.New();
        var context = CreateContext(targetUserKey: target);

        f.IdentifierNormalizer
            .Setup(x => x.Normalize(
                UserIdentifierType.Username, "Alice"))
            .Returns(new NormalizedIdentifier(
                "Alice", "alice", true, null));

        f.IdentifierStore
            .Setup(x => x.ExistsAsync(
                It.Is<IdentifierExistenceQuery>(q =>
                    q.Type == UserIdentifierType.Username &&
                    q.NormalizedValue == "alice" &&
                    q.Scope == IdentifierExistenceScope.WithinUser &&
                    q.UserKey == target),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UserIdentifierExistenceResult(Exists: true));

        var result = await f.Sut.UserIdentifierExistsAsync(
            context,
            UserIdentifierType.Username,
            "Alice",
            IdentifierExistenceScope.WithinUser, ct: TestContext.Current.CancellationToken);

        result.Should().BeTrue();
    }

    [Fact]
    public async Task UserIdentifierExistsAsync_WhenStoreReportsMissing_ReturnsFalse()
    {
        var f = CreateFixture();
        var context = CreateContext();

        f.IdentifierNormalizer
            .Setup(x => x.Normalize(
                UserIdentifierType.Username, "missing"))
            .Returns(new NormalizedIdentifier(
                "missing", "missing", true, null));

        f.IdentifierStore
            .Setup(x => x.ExistsAsync(
                It.Is<IdentifierExistenceQuery>(q =>
                    q.Type == UserIdentifierType.Username &&
                    q.NormalizedValue == "missing" &&
                    q.Scope == IdentifierExistenceScope.TenantPrimaryOnly &&
                    q.UserKey == null),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UserIdentifierExistenceResult(Exists: false));

        var result = await f.Sut.UserIdentifierExistsAsync(
            context, UserIdentifierType.Username, "missing", ct: TestContext.Current.CancellationToken);

        result.Should().BeFalse();
    }

    [Fact]
    public async Task GetUsersByKeysAsync_WhenOver250Keys_ThrowsValidationException()
    {
        var f = CreateFixture();

        var context = CreateContext(
            action: UAuthActions.Users.GetByKeysAdmin);

        var keys = Enumerable.Range(0, 251)
            .Select(_ => UserKey.New())
            .ToArray();

        var act = () => f.Sut.GetUsersByKeysAsync(context, keys);

        await act.Should()
            .ThrowAsync<UAuthValidationException>();

        f.QueryStoreFactory.VerifyNoOtherCalls();
        f.QueryStore.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetUsersByKeysAsync_WhenEmpty_ReturnsEmptyWithoutStoreAccess()
    {
        var f = CreateFixture();

        var context = CreateContext(
            action: UAuthActions.Users.GetByKeysAdmin);

        var result = await f.Sut.GetUsersByKeysAsync(
            context,
            Array.Empty<UserKey>(), ct: TestContext.Current.CancellationToken);

        result.Should().BeEmpty();

        f.QueryStoreFactory.VerifyNoOtherCalls();
        f.QueryStore.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetUsersByKeysAsync_ShouldNormalizeKeysAndUseResourceTenant()
    {
        var f = CreateFixture();

        var context = CreateContext(
            action: UAuthActions.Users.GetByKeysAdmin);

        var first = UserKey.New();
        var second = UserKey.New();

        var expected = new UserSummary[]
        {
        new()
        {
            UserKey = first,
            DisplayName = "Alice",
            Status = UserStatus.Active,
            CreatedAt = Now
        },
        new()
        {
            UserKey = second,
            DisplayName = "Bob",
            Status = UserStatus.Active,
            CreatedAt = Now
        }
        };

        f.QueryStore
            .Setup(x => x.GetByKeysAsync(
                It.Is<IReadOnlyCollection<UserKey>>(keys =>
                    keys.Count == 2 &&
                    keys.Contains(first) &&
                    keys.Contains(second)),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(expected);

        var result = await f.Sut.GetUsersByKeysAsync(
            context,
            [first, first, second], ct: TestContext.Current.CancellationToken);

        result.Should().BeEquivalentTo(expected);

        f.QueryStoreFactory.Verify(
            x => x.Create(context.ResourceTenant),
            Times.Once);

        f.QueryStore.Verify(
            x => x.GetByKeysAsync(
                It.Is<IReadOnlyCollection<UserKey>>(keys =>
                    keys.Count == 2),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task GetUsersByKeysAsync_When250DistinctKeys_ExecutesSuccessfully()
    {
        var f = CreateFixture();

        var context = CreateContext(
            action: UAuthActions.Users.GetByKeysAdmin);

        var keys = Enumerable.Range(0, 250)
            .Select(_ => UserKey.New())
            .ToArray();

        f.QueryStore
            .Setup(x => x.GetByKeysAsync(
                It.Is<IReadOnlyCollection<UserKey>>(x =>
                    x.Count == 250),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(Array.Empty<UserSummary>());

        var result = await f.Sut.GetUsersByKeysAsync(
            context,
            keys, ct: TestContext.Current.CancellationToken);

        result.Should().BeEmpty();

        f.QueryStore.Verify(x => x.GetByKeysAsync(
            It.Is<IReadOnlyCollection<UserKey>>(x =>
                x.Count == 250),
            It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task Adding_identifier_should_fail_when_global_limit_reached()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync(configureServer: o =>
        {
            o.Identifiers.Behavior.MaxIdentifiersPerUser = 1;
        });

        await using var scope = runtime.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<IUserApplicationService>();
        var context = TestAccessContext.ForUser(
            TestUsers.User,
            UserIdentifiers.AddSelf);

        var act = () => service.AddUserIdentifierAsync(
            context,
            new AddUserIdentifierRequest
            {
                Type = UserIdentifierType.Phone,
                Value = "+905551234567"
            });

        await act.Should()
            .ThrowAsync<UAuthIdentifierValidationException>()
            .WithMessage("*identifier_total_limit_exceeded*");
    }

    [Fact]
    public async Task Adding_identifier_should_fail_when_type_limit_reached()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync(configureServer: o =>
        {
            o.Identifiers.Behavior.MaxIdentifiersPerType = new()
            {
                [UserIdentifierType.Email] = 1
            };
        });

        await using var scope = runtime.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<IUserApplicationService>();
        var context = TestAccessContext.ForUser(
            TestUsers.User,
            UserIdentifiers.AddSelf);

        var act = () => service.AddUserIdentifierAsync(
            context,
            new AddUserIdentifierRequest
            {
                Type = UserIdentifierType.Email,
                Value = "another@example.com"
            });

        await act.Should()
            .ThrowAsync<UAuthIdentifierValidationException>()
            .WithMessage("*identifier_type_limit_exceeded*");
    }

    [Fact]
    public async Task CreateUserAsync_WhenGlobalIdentifierLimitExceeded_ThrowsWithoutPersisting()
    {
        var f = CreateFixtureWithOptions(options =>
        {
            options.Identifiers.Behavior.MaxIdentifiersPerUser = 2;
        });

        var context = CreateContext();

        var request = new CreateUserRequest
        {
            UserName = "alice",
            Email = "alice@example.com",
            Phone = "+905551112233"
        };

        SetupValidCreate(f, context, request);

        var act = () => f.Sut.CreateUserAsync(context, request);

        await act.Should()
            .ThrowAsync<UAuthIdentifierValidationException>()
            .WithMessage("*identifier_total_limit_exceeded*");

        f.LifecycleStore.Verify(
            x => x.AddAsync(
                It.IsAny<UserLifecycle>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.ProfileStore.Verify(
            x => x.AddAsync(
                It.IsAny<UserProfile>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.IdentifierStore.Verify(
            x => x.AddAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task CreateUserAsync_WhenIdentifierCountEqualsLimit_Succeeds()
    {
        var f = CreateFixtureWithOptions(options =>
        {
            options.Identifiers.Behavior.MaxIdentifiersPerUser = 2;
        });

        var context = CreateContext();

        var request = new CreateUserRequest
        {
            UserName = "alice",
            Email = "alice@example.com"
        };

        SetupValidCreate(f, context, request);
        SetupSuccessfulCreatePersistence(f);

        var result = await f.Sut.CreateUserAsync(context, request, ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();

        f.LifecycleStore.Verify(
            x => x.AddAsync(
                It.IsAny<UserLifecycle>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.ProfileStore.Verify(
            x => x.AddAsync(
                It.IsAny<UserProfile>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.IdentifierStore.Verify(
            x => x.AddAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<CancellationToken>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task CreateUserAsync_WithDefaultLimit_AllowsThreeInitialIdentifiers()
    {
        var f = CreateFixture();
        var context = CreateContext();

        var request = new CreateUserRequest
        {
            UserName = "alice",
            Email = "alice@example.com",
            Phone = "+905551112233"
        };

        SetupValidCreate(f, context, request);
        SetupSuccessfulCreatePersistence(f);

        var result = await f.Sut.CreateUserAsync(context, request, ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();

        f.IdentifierStore.Verify(
            x => x.AddAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<CancellationToken>()),
            Times.Exactly(3));
    }

    [Fact]
    public async Task CreateUserAsync_WhenProfileFieldExceedsLimit_DoesNotPersist()
    {
        var f = CreateFixture();
        var context = CreateContext();

        var request = new CreateUserRequest
        {
            UserName = "alice",
            FirstName = new string('x', UserProfileLimits.FirstName + 1)
        };

        // Simulate an application validator that accepts the request.
        SetupValidCreate(f, context, request);

        var act = () => f.Sut.CreateUserAsync(context, request);

        var exception = await act.Should().ThrowAsync<UAuthValidationException>();
        exception.Which.Code.Should().Be("profile_field_too_long");

        f.LifecycleStore.Verify(
            x => x.AddAsync(
                It.IsAny<UserLifecycle>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.ProfileStore.Verify(
            x => x.AddAsync(
                It.IsAny<UserProfile>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.IdentifierStore.Verify(
            x => x.AddAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.Atomic.Verify(
            x => x.ExecuteAsync<(UserCreateResult, UserKey?)>(
                It.IsAny<Func<CancellationToken, Task<(UserCreateResult, UserKey?)>>>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task CreateProfileAsync_WhenMetadataExceedsLimit_DoesNotPersist()
    {
        var f = CreateFixtureWithOptions(options =>
        {
            options.UserProfile.EnableMultiProfile = true;
        });

        var userKey = UserKey.New();

        var context = CreateContext(
            actorUserKey: userKey,
            targetUserKey: userKey);

        var profileKey = ProfileKey.Parse("secondary", null);

        var request = new CreateProfileRequest
        {
            ProfileKey = profileKey,
            Metadata = Enumerable
                .Range(0, UserProfileLimits.MetadataEntries + 1)
                .ToDictionary(
                    x => $"key{x}",
                    _ => "value")
        };

        f.ProfileStore
            .Setup(x => x.ExistsAsync(
                It.IsAny<UserProfileKey>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(false);

        var act = () => f.Sut.CreateProfileAsync(context, request);

        var exception = await act.Should().ThrowAsync<UAuthValidationException>();
        exception.Which.Code.Should().Be("profile_metadata_entries_exceeded");

        f.ProfileStore.Verify(
            x => x.AddAsync(
                It.IsAny<UserProfile>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task UpdateUserProfileAsync_WhenFieldExceedsLimit_DoesNotMutateOrPersist()
    {
        var f = CreateFixture();

        var userKey = UserKey.New();

        var context = CreateContext(
            actorUserKey: userKey,
            targetUserKey: userKey);

        var profile = UserProfile.Create(
            Guid.NewGuid(),
            context.ResourceTenant,
            userKey,
            ProfileKey.Default,
            Now.AddDays(-1),
            firstName: "Alice",
            lastName: "Smith",
            displayName: "Alice Smith");

        var originalVersion = profile.Version;
        var originalUpdatedAt = profile.UpdatedAt;

        f.ProfileStore
            .Setup(x => x.GetAsync(
                It.IsAny<UserProfileKey>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(profile);

        var request = new UpdateProfileRequest
        {
            FirstName = new string('x', UserProfileLimits.FirstName + 1),
            LastName = "Changed",
            DisplayName = "Changed Name"
        };

        var act = () => f.Sut.UpdateUserProfileAsync(context, request);

        var exception = await act.Should().ThrowAsync<UAuthValidationException>();
        exception.Which.Code.Should().Be("profile_field_too_long");

        // The existing tracked entity must remain unchanged.
        profile.FirstName.Should().Be("Alice");
        profile.LastName.Should().Be("Smith");
        profile.DisplayName.Should().Be("Alice Smith");

        profile.Version.Should().Be(originalVersion);
        profile.UpdatedAt.Should().Be(originalUpdatedAt);

        f.ProfileStore.Verify(
            x => x.SaveAsync(
                It.IsAny<UserProfile>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task RestoreUserAsync_RestoresLifecycleAndInvokesIntegrations()
    {
        var integration =
            new Mock<IUserLifecycleIntegration>(MockBehavior.Strict);

        var observed = new List<IAuthEventContext>();
        var f = CreateFixtureWithOptions(options => CaptureEvents(options, observed), integration.Object);

        var target = UserKey.New();

        var context = CreateContext(
            actorUserKey: UserKey.New(),
            targetUserKey: target,
            action: UAuthActions.Users.RestoreAdmin);

        var lifecycle = CreateDeletedLifecycle(
            context,
            Now.AddDays(-5),
            version: 7);

        var key = new UserLifecycleKey(
            context.ResourceTenant,
            target);

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(lifecycle);

        f.LifecycleStore
            .Setup(x => x.RestoreAsync(
                key,
                7,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        integration
            .Setup(x => x.OnUserRestoredAsync(
                context.ResourceTenant,
                target,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.RestoreUserAsync(context, ct);
        Assert.Equal(target, Assert.IsType<AccountRestoredContext>(Assert.Single(observed)).SubjectUserKey);

        f.LifecycleStore.Verify(
            x => x.RestoreAsync(
                key,
                7,
                Now,
                It.IsAny<CancellationToken>()),
            Times.Once);

        integration.Verify(
            x => x.OnUserRestoredAsync(
                context.ResourceTenant,
                target,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.Atomic.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task<UserKey?>>>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.Access.Verify(
            x => x.ExecuteAsync(
                context,
                It.IsAny<AccessCommand<UserKey?>>(),
                ct),
            Times.Once);

        f.SessionStore.VerifyNoOtherCalls();
        f.RefreshTokenStore.VerifyNoOtherCalls();
        f.AuthenticationSecurityStateStore.VerifyNoOtherCalls();
        f.IdentifierStore.VerifyNoOtherCalls();
        f.ProfileStore.VerifyNoOtherCalls();

        integration.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RestoreUserAsync_WhenUserDoesNotExist_ThrowsNotFound()
    {
        var integration =
            new Mock<IUserLifecycleIntegration>(MockBehavior.Strict);

        var f = CreateFixture(integration.Object);

        var target = UserKey.New();

        var context = CreateContext(
            targetUserKey: target,
            action: UAuthActions.Users.RestoreAdmin);

        var key = new UserLifecycleKey(
            context.ResourceTenant,
            target);

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((UserLifecycle?)null);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.RestoreUserAsync(context, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthNotFoundException>();

        exception.Which.Code.Should().Be("user_not_found");

        f.LifecycleStore.Verify(
            x => x.RestoreAsync(
                It.IsAny<UserLifecycleKey>(),
                It.IsAny<long>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        integration.VerifyNoOtherCalls();

        VerifyNoPurgeWrites(f);
    }

    [Fact]
    public async Task RestoreUserAsync_WhenUserIsNotDeleted_ThrowsConflict()
    {
        var integration =
            new Mock<IUserLifecycleIntegration>(MockBehavior.Strict);

        var f = CreateFixture(integration.Object);

        var target = UserKey.New();

        var context = CreateContext(
            targetUserKey: target,
            action: UAuthActions.Users.RestoreAdmin);

        var lifecycle = UserLifecycle.Create(
            context.ResourceTenant,
            target,
            Now.AddDays(-10));

        var key = new UserLifecycleKey(
            context.ResourceTenant,
            target);

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(lifecycle);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.RestoreUserAsync(context, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should().Be("entity_not_deleted");

        f.LifecycleStore.Verify(
            x => x.RestoreAsync(
                It.IsAny<UserLifecycleKey>(),
                It.IsAny<long>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        integration.VerifyNoOtherCalls();

        VerifyNoPurgeWrites(f);
    }

    [Fact]
    public async Task RestoreUserAsync_WhenStoreFails_DoesNotInvokeIntegrations()
    {
        var integration =
            new Mock<IUserLifecycleIntegration>(MockBehavior.Strict);

        var f = CreateFixture(integration.Object);

        var context = CreateContext(
            targetUserKey: UserKey.New(),
            action: UAuthActions.Users.RestoreAdmin);

        var lifecycle = CreateDeletedLifecycle(
            context,
            Now.AddDays(-5));

        var key = new UserLifecycleKey(
            lifecycle.Tenant,
            lifecycle.UserKey);

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(lifecycle);

        f.LifecycleStore
            .Setup(x => x.RestoreAsync(
                key,
                lifecycle.Version,
                Now,
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(
                new UAuthConcurrencyException(
                    "entity_concurrency_conflict"));

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.RestoreUserAsync(context, ct);

        await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();

        integration.VerifyNoOtherCalls();

        f.SessionStore.VerifyNoOtherCalls();
        f.RefreshTokenStore.VerifyNoOtherCalls();
        f.IdentifierStore.VerifyNoOtherCalls();
        f.ProfileStore.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task PurgeUserAsync_PurgesAllOwnedDataWithinSerializableExecution()
    {
        var integration =
            new Mock<IUserLifecycleIntegration>(MockBehavior.Strict);

        var observed = new List<IAuthEventContext>();
        var f = CreateFixtureWithOptions(
            options =>
            {
                CaptureEvents(options, observed);
                options.SoftDelete.MinimumPurgeAge =
                    TimeSpan.FromDays(30);
            },
            integration.Object);

        var target = UserKey.New();

        var context = CreateContext(
            actorUserKey: UserKey.New(),
            targetUserKey: target,
            action: UAuthActions.Users.PurgeAdmin);

        var lifecycle = CreateDeletedLifecycle(
            context,
            Now.AddDays(-40),
            version: 9);

        var cutoff = Now.AddDays(-30);

        var key = new UserLifecycleKey(
            context.ResourceTenant,
            target);

        SetupPurgePersistence(f, lifecycle, cutoff);

        integration
            .Setup(x => x.OnUserPurgingAsync(
                context.ResourceTenant,
                target,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.PurgeUserAsync(context, ct);
        Assert.Equal(target, Assert.IsType<AccountPurgedContext>(Assert.Single(observed)).SubjectUserKey);

        f.Atomic.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task<UserKey?>>>(),
                UAuthAtomicRequirement.Serializable,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.RefreshTokenStore.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.RefreshTokenStore.Verify(
            x => x.PurgeByUserAsync(
                target,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.SessionStore.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.SessionStore.Verify(
            x => x.PurgeByUserAsync(
                target,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.AuthenticationSecurityStateStore.Verify(
            x => x.PurgeByUserAsync(
                target,
                It.IsAny<CancellationToken>()),
            Times.Once);

        integration.Verify(
            x => x.OnUserPurgingAsync(
                context.ResourceTenant,
                target,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.IdentifierStore.Verify(
            x => x.PurgeByUserAsync(
                target,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.ProfileStore.Verify(
            x => x.PurgeByUserAsync(
                target,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.LifecycleStore.Verify(
            x => x.PurgeAsync(
                key,
                9,
                cutoff,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.Access.Verify(
            x => x.ExecuteAsync(
                context,
                It.IsAny<AccessCommand<UserKey?>>(),
                ct),
            Times.Once);

        f.RefreshTokenStore.VerifyNoOtherCalls();
        f.SessionStore.VerifyNoOtherCalls();
        f.AuthenticationSecurityStateStore.VerifyNoOtherCalls();
        f.IdentifierStore.VerifyNoOtherCalls();
        f.ProfileStore.VerifyNoOtherCalls();

        integration.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task PurgeUserAsync_PurgesLifecycleAfterAllDependentData()
    {
        var integration =
            new Mock<IUserLifecycleIntegration>(MockBehavior.Strict);

        var f = CreateFixtureWithOptions(
            options =>
            {
                options.SoftDelete.MinimumPurgeAge =
                    TimeSpan.Zero;
            },
            integration.Object);

        var context = CreateContext(
            targetUserKey: UserKey.New(),
            action: UAuthActions.Users.PurgeAdmin);

        var lifecycle = CreateDeletedLifecycle(
            context,
            Now.AddDays(-1));

        var user = lifecycle.UserKey;

        var key = new UserLifecycleKey(
            lifecycle.Tenant,
            user);

        SetupPurgePersistence(f, lifecycle, Now);

        var operations = new List<string>();

        f.RefreshTokenStore
            .Setup(x => x.PurgeByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .Callback(() => operations.Add("refresh"))
            .Returns(Task.CompletedTask);

        f.SessionStore
            .Setup(x => x.PurgeByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .Callback(() => operations.Add("sessions"))
            .Returns(Task.CompletedTask);

        f.AuthenticationSecurityStateStore
            .Setup(x => x.PurgeByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .Callback(() => operations.Add("security"))
            .Returns(Task.CompletedTask);

        integration
            .Setup(x => x.OnUserPurgingAsync(
                lifecycle.Tenant,
                user,
                It.IsAny<CancellationToken>()))
            .Callback(() => operations.Add("integration"))
            .Returns(Task.CompletedTask);

        f.IdentifierStore
            .Setup(x => x.PurgeByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .Callback(() => operations.Add("identifiers"))
            .Returns(Task.CompletedTask);

        f.ProfileStore
            .Setup(x => x.PurgeByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .Callback(() => operations.Add("profiles"))
            .Returns(Task.CompletedTask);

        f.LifecycleStore
            .Setup(x => x.PurgeAsync(
                key,
                lifecycle.Version,
                Now,
                It.IsAny<CancellationToken>()))
            .Callback(() => operations.Add("lifecycle"))
            .Returns(Task.CompletedTask);

        await f.Sut.PurgeUserAsync(
            context,
            TestContext.Current.CancellationToken);

        operations.Should().Equal(
            "refresh",
            "sessions",
            "security",
            "integration",
            "identifiers",
            "profiles",
            "lifecycle");
    }

    [Fact]
    public async Task PurgeUserAsync_WhenUserDoesNotExist_ThrowsNotFound()
    {
        var integration =
            new Mock<IUserLifecycleIntegration>(MockBehavior.Strict);

        var f = CreateFixture(integration.Object);

        var context = CreateContext(
            targetUserKey: UserKey.New(),
            action: UAuthActions.Users.PurgeAdmin);

        var key = new UserLifecycleKey(
            context.ResourceTenant,
            context.GetTargetUserKey());

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((UserLifecycle?)null);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.PurgeUserAsync(context, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthNotFoundException>();

        exception.Which.Code.Should().Be("user_not_found");

        VerifyNoPurgeWrites(f);

        integration.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task PurgeUserAsync_WhenUserIsNotDeleted_RejectsBeforeAnyPurge()
    {
        var integration =
            new Mock<IUserLifecycleIntegration>(MockBehavior.Strict);

        var f = CreateFixtureWithOptions(
            options =>
            {
                options.SoftDelete.MinimumPurgeAge =
                    TimeSpan.Zero;
            },
            integration.Object);

        var context = CreateContext(
            targetUserKey: UserKey.New(),
            action: UAuthActions.Users.PurgeAdmin);

        var lifecycle = UserLifecycle.Create(
            context.ResourceTenant,
            context.GetTargetUserKey(),
            Now.AddDays(-100));

        var key = new UserLifecycleKey(
            lifecycle.Tenant,
            lifecycle.UserKey);

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(lifecycle);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.PurgeUserAsync(context, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should().Be("entity_not_deleted");

        VerifyNoPurgeWrites(f);

        integration.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(29)]
    public async Task PurgeUserAsync_WhenRetentionPeriodHasNotElapsed_RejectsBeforeAnyPurge(int deletedDaysAgo)
    {
        var integration =
            new Mock<IUserLifecycleIntegration>(MockBehavior.Strict);

        var f = CreateFixtureWithOptions(
            options =>
            {
                options.SoftDelete.MinimumPurgeAge =
                    TimeSpan.FromDays(30);
            },
            integration.Object);

        var context = CreateContext(
            targetUserKey: UserKey.New(),
            action: UAuthActions.Users.PurgeAdmin);

        var lifecycle = CreateDeletedLifecycle(
            context,
            Now.AddDays(-deletedDaysAgo));

        var key = new UserLifecycleKey(
            lifecycle.Tenant,
            lifecycle.UserKey);

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(lifecycle);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.PurgeUserAsync(context, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should()
            .Be("purge_retention_period_not_elapsed");

        VerifyNoPurgeWrites(f);

        integration.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(30)]
    [InlineData(90)]
    public async Task PurgeUserAsync_WhenRetentionBoundaryIsReached_AllowsPurge(int minimumAgeDays)
    {
        var minimumAge = TimeSpan.FromDays(minimumAgeDays);

        var f = CreateFixtureWithOptions(
            options =>
            {
                options.SoftDelete.MinimumPurgeAge = minimumAge;
            });

        var context = CreateContext(
            targetUserKey: UserKey.New(),
            action: UAuthActions.Users.PurgeAdmin);

        var cutoff = Now - minimumAge;

        var lifecycle = CreateDeletedLifecycle(
            context,
            cutoff);

        SetupPurgePersistence(f, lifecycle, cutoff);

        await f.Sut.PurgeUserAsync(
            context,
            TestContext.Current.CancellationToken);

        f.LifecycleStore.Verify(
            x => x.PurgeAsync(
                new UserLifecycleKey(
                    lifecycle.Tenant,
                    lifecycle.UserKey),
                lifecycle.Version,
                cutoff,
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task PurgeUserAsync_WhenDeletionTimestampIsInFuture_RejectsPurge()
    {
        var f = CreateFixtureWithOptions(
            options =>
            {
                options.SoftDelete.MinimumPurgeAge =
                    TimeSpan.Zero;
            });

        var context = CreateContext(
            targetUserKey: UserKey.New(),
            action: UAuthActions.Users.PurgeAdmin);

        var lifecycle = CreateDeletedLifecycle(
            context,
            Now.AddMinutes(1));

        var key = new UserLifecycleKey(
            lifecycle.Tenant,
            lifecycle.UserKey);

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(lifecycle);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.PurgeUserAsync(context, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should()
            .Be("purge_retention_period_not_elapsed");

        VerifyNoPurgeWrites(f);
    }

    [Theory]
    [InlineData("refresh", 0)]
    [InlineData("sessions", 1)]
    [InlineData("security", 2)]
    [InlineData("integration", 3)]
    [InlineData("identifiers", 4)]
    [InlineData("profiles", 5)]
    [InlineData("lifecycle", 6)]
    public async Task PurgeUserAsync_WhenCascadeStepFails_StopsExecutionAndPropagatesFailure(string failureStep, int failureIndex)
    {
        var integration =
            new Mock<IUserLifecycleIntegration>(MockBehavior.Strict);

        var f = CreateFixtureWithOptions(
            options =>
            {
                options.SoftDelete.MinimumPurgeAge =
                    TimeSpan.Zero;
            },
            integration.Object);

        var context = CreateContext(
            targetUserKey: UserKey.New(),
            action: UAuthActions.Users.PurgeAdmin);

        var lifecycle = CreateDeletedLifecycle(
            context,
            Now.AddDays(-1));

        var user = lifecycle.UserKey;

        var key = new UserLifecycleKey(
            lifecycle.Tenant,
            user);

        SetupPurgePersistence(f, lifecycle, Now);

        var operations = new List<string>();

        Task ExecuteStep(string step)
        {
            operations.Add(step);

            if (step == failureStep)
            {
                return Task.FromException(
                    new InvalidOperationException(
                        $"simulated_purge_failure_{step}"));
            }

            return Task.CompletedTask;
        }

        f.RefreshTokenStore
            .Setup(x => x.PurgeByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .Returns(() => ExecuteStep("refresh"));

        f.SessionStore
            .Setup(x => x.PurgeByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .Returns(() => ExecuteStep("sessions"));

        f.AuthenticationSecurityStateStore
            .Setup(x => x.PurgeByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .Returns(() => ExecuteStep("security"));

        integration
            .Setup(x => x.OnUserPurgingAsync(
                lifecycle.Tenant,
                user,
                It.IsAny<CancellationToken>()))
            .Returns(() => ExecuteStep("integration"));

        f.IdentifierStore
            .Setup(x => x.PurgeByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .Returns(() => ExecuteStep("identifiers"));

        f.ProfileStore
            .Setup(x => x.PurgeByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .Returns(() => ExecuteStep("profiles"));

        f.LifecycleStore
            .Setup(x => x.PurgeAsync(
                key,
                lifecycle.Version,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(() => ExecuteStep("lifecycle"));

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.PurgeUserAsync(context, ct);

        await act.Should()
            .ThrowAsync<InvalidOperationException>()
            .WithMessage(
                $"simulated_purge_failure_{failureStep}");

        var expectedOrder = new[]
        {
        "refresh",
        "sessions",
        "security",
        "integration",
        "identifiers",
        "profiles",
        "lifecycle"
    };

        operations.Should().Equal(
            expectedOrder.Take(failureIndex + 1));

        f.Atomic.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task<UserKey?>>>(),
                UAuthAtomicRequirement.Serializable,
                It.IsAny<CancellationToken>()),
            Times.Once);

        if (failureStep != "lifecycle")
        {
            f.LifecycleStore.Verify(
                x => x.PurgeAsync(
                    It.IsAny<UserLifecycleKey>(),
                    It.IsAny<long>(),
                    It.IsAny<DateTimeOffset>(),
                    It.IsAny<CancellationToken>()),
                Times.Never);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AccountLifecycleOperation_WhenAccessIsDenied_DoesNotExecuteCommand(bool purge)
    {
        var integration =
            new Mock<IUserLifecycleIntegration>(MockBehavior.Strict);

        var observed = new List<IAuthEventContext>();
        var f = CreateFixtureWithOptions(options => CaptureEvents(options, observed), integration.Object);

        var context = CreateContext(
            targetUserKey: UserKey.New(),
            action: purge
                ? UAuthActions.Users.PurgeAdmin
                : UAuthActions.Users.RestoreAdmin);

        f.Access
            .Setup(x => x.ExecuteAsync(
                context,
                It.IsAny<AccessCommand<UserKey?>>(),
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(
                new UnauthorizedAccessException());

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeUserAsync(context, ct)
            : f.Sut.RestoreUserAsync(context, ct);

        await act.Should()
            .ThrowAsync<UnauthorizedAccessException>();
        Assert.Empty(observed);

        f.Atomic.VerifyNoOtherCalls();
        f.LifecycleStore.VerifyNoOtherCalls();
        f.IdentifierStore.VerifyNoOtherCalls();
        f.ProfileStore.VerifyNoOtherCalls();
        f.SessionStore.VerifyNoOtherCalls();
        f.RefreshTokenStore.VerifyNoOtherCalls();
        f.AuthenticationSecurityStateStore.VerifyNoOtherCalls();

        integration.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AccountLifecycleOperation_WhenCancelled_DoesNotAccessPersistence(bool purge)
    {
        var f = CreateFixture();

        var context = CreateContext(
            targetUserKey: UserKey.New(),
            action: purge
                ? UAuthActions.Users.PurgeAdmin
                : UAuthActions.Users.RestoreAdmin);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Func<Task> act = () => purge
            ? f.Sut.PurgeUserAsync(context, cts.Token)
            : f.Sut.RestoreUserAsync(context, cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        f.Access.VerifyNoOtherCalls();
        f.Atomic.VerifyNoOtherCalls();
        f.LifecycleStore.VerifyNoOtherCalls();
        f.IdentifierStore.VerifyNoOtherCalls();
        f.ProfileStore.VerifyNoOtherCalls();
        f.SessionStore.VerifyNoOtherCalls();
        f.RefreshTokenStore.VerifyNoOtherCalls();
        f.AuthenticationSecurityStateStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RestoreProfileAsync_WhenValid_RestoresTargetProfile(bool admin)
    {
        var f = CreateFixtureWithOptions(options =>
        {
            options.UserProfile.EnableMultiProfile = true;
        });

        var target = UserKey.New();

        var context = CreateContext(
            actorUserKey: admin ? UserKey.New() : target,
            targetUserKey: target);

        var profileKey = ProfileKey.Parse("secondary", null);

        var profile = CreateLifecycleTestProfile(
            context,
            profileKey,
            Now.AddDays(-5));

        profile.Version = 7;

        var key = new UserProfileKey(
            context.ResourceTenant,
            target,
            profileKey);

        SetupProfileLookup(f, context, profileKey, profile);

        f.ProfileStore
            .Setup(x => x.RestoreAsync(
                key,
                7,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.RestoreProfileAsync(
            context, profileKey, ct);

        f.ProfileStore.Verify(
            x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.ProfileStore.Verify(
            x => x.RestoreAsync(
                key,
                7,
                Now,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.Atomic.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.Access.Verify(
            x => x.ExecuteAsync(
                context,
                It.IsAny<AccessCommand>(),
                ct),
            Times.Once);

        f.ProfileStore.VerifyNoOtherCalls();

        f.IdentifierStore.VerifyNoOtherCalls();
        f.SessionStore.VerifyNoOtherCalls();
        f.RefreshTokenStore.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RestoreProfileAsync_WhenMultiProfileDisabled_ThrowsConflict()
    {
        var f = CreateFixtureWithOptions(options =>
        {
            options.UserProfile.EnableMultiProfile = false;
        });

        var context = CreateContext();

        var profileKey = ProfileKey.Parse("secondary", null);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.RestoreProfileAsync(
            context, profileKey, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should()
            .Be("multi_profile_disabled");

        f.ProfileStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProfileLifecycleOperation_WhenProfileDoesNotExist_ThrowsNotFound(bool purge)
    {
        var f = CreateFixtureWithOptions(options =>
        {
            options.UserProfile.EnableMultiProfile = true;
        });

        var context = CreateContext(
            targetUserKey: UserKey.New());

        var profileKey = ProfileKey.Parse("secondary", null);

        SetupProfileLookup(f, context, profileKey, null);

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeProfileAsync(context, profileKey, ct)
            : f.Sut.RestoreProfileAsync(context, profileKey, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthNotFoundException>();

        exception.Which.Code.Should().Be("profile_not_found");

        VerifyNoProfileLifecycleWrites(f);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProfileLifecycleOperation_WhenProfileIsNotDeleted_ThrowsConflict(bool purge)
    {
        var f = CreateFixtureWithOptions(options =>
        {
            options.UserProfile.EnableMultiProfile = true;
            options.SoftDelete.MinimumPurgeAge = TimeSpan.Zero;
        });

        var context = CreateContext(
            targetUserKey: UserKey.New());

        var profileKey = ProfileKey.Parse("secondary", null);

        var profile = CreateLifecycleTestProfile(
            context, profileKey);

        SetupProfileLookup(f, context, profileKey, profile);

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeProfileAsync(context, profileKey, ct)
            : f.Sut.RestoreProfileAsync(context, profileKey, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should().Be("entity_not_deleted");

        VerifyNoProfileLifecycleWrites(f);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PurgeProfileAsync_WhenProfileIsDefault_ThrowsConflict(bool multiProfileEnabled)
    {
        var f = CreateFixtureWithOptions(options =>
        {
            options.UserProfile.EnableMultiProfile =
                multiProfileEnabled;

            options.SoftDelete.MinimumPurgeAge =
                TimeSpan.Zero;
        });

        var context = CreateContext(
            targetUserKey: UserKey.New());

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.PurgeProfileAsync(
            context, ProfileKey.Default, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should()
            .Be("default_profile_cannot_be_purged");

        f.ProfileStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(true, 0)]
    [InlineData(true, 30)]
    [InlineData(false, 0)]
    [InlineData(false, 30)]
    public async Task PurgeProfileAsync_WhenRetentionBoundaryReached_PurgesProfile(bool multiProfileEnabled, int minimumAgeDays)
    {
        var minimumAge = TimeSpan.FromDays(minimumAgeDays);

        var f = CreateFixtureWithOptions(options =>
        {
            options.UserProfile.EnableMultiProfile =
                multiProfileEnabled;

            options.SoftDelete.MinimumPurgeAge = minimumAge;
        });

        var target = UserKey.New();

        var context = CreateContext(
            actorUserKey: UserKey.New(),
            targetUserKey: target);

        var profileKey = ProfileKey.Parse("secondary", null);

        var cutoff = Now - minimumAge;

        var profile = CreateLifecycleTestProfile(
            context, profileKey, cutoff);

        profile.Version = 9;

        var key = new UserProfileKey(
            context.ResourceTenant,
            target,
            profileKey);

        SetupProfileLookup(f, context, profileKey, profile);

        f.ProfileStore
            .Setup(x => x.PurgeAsync(
                key,
                9,
                cutoff,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.PurgeProfileAsync(
            context, profileKey, ct);

        f.ProfileStore.Verify(
            x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.ProfileStore.Verify(
            x => x.PurgeAsync(
                key,
                9,
                cutoff,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.Atomic.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.Access.Verify(
            x => x.ExecuteAsync(
                context,
                It.IsAny<AccessCommand>(),
                ct),
            Times.Once);

        f.ProfileStore.VerifyNoOtherCalls();

        f.LifecycleStore.VerifyNoOtherCalls();
        f.IdentifierStore.VerifyNoOtherCalls();
        f.SessionStore.VerifyNoOtherCalls();
        f.RefreshTokenStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(29)]
    public async Task PurgeProfileAsync_WhenRetentionPeriodNotElapsed_ThrowsConflict(int deletedDaysAgo)
    {
        var f = CreateFixtureWithOptions(options =>
        {
            options.UserProfile.EnableMultiProfile = true;

            options.SoftDelete.MinimumPurgeAge =
                TimeSpan.FromDays(30);
        });

        var context = CreateContext(
            targetUserKey: UserKey.New());

        var profileKey = ProfileKey.Parse("secondary", null);

        var profile = CreateLifecycleTestProfile(
            context,
            profileKey,
            Now.AddDays(-deletedDaysAgo));

        SetupProfileLookup(f, context, profileKey, profile);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.PurgeProfileAsync(
            context, profileKey, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should()
            .Be("purge_retention_period_not_elapsed");

        VerifyNoProfileLifecycleWrites(f);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task ProfileLifecycleOperation_WhenOwnerIsUnavailable_DoesNotAccessProfileStore(bool purge, bool ownerDeleted)
    {
        var f = CreateFixtureWithOptions(options =>
        {
            options.UserProfile.EnableMultiProfile = true;
            options.SoftDelete.MinimumPurgeAge = TimeSpan.Zero;
        });

        var target = UserKey.New();

        var context = CreateContext(
            actorUserKey: UserKey.New(),
            targetUserKey: target);

        var profileKey = ProfileKey.Parse("secondary", null);

        f.UserRuntime
            .Setup(x => x.GetAsync(
                context.ResourceTenant,
                target,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(ownerDeleted
                ? new UserRuntimeRecord
                {
                    UserKey = target,
                    Exists = true,
                    IsDeleted = true,
                    IsActive = false,
                    CanAuthenticate = false,
                    SecurityVersion = 1
                }
                : null);

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeProfileAsync(context, profileKey, ct)
            : f.Sut.RestoreProfileAsync(context, profileKey, ct);

        await act.Should()
            .ThrowAsync<UAuthException>();

        f.UserRuntime.Verify(
            x => x.GetAsync(
                context.ResourceTenant,
                target,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.ProfileStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProfileLifecycleOperation_WhenStoreReportsConcurrencyConflict_PropagatesFailure(bool purge)
    {
        var f = CreateFixtureWithOptions(options =>
        {
            options.UserProfile.EnableMultiProfile = true;
            options.SoftDelete.MinimumPurgeAge = TimeSpan.Zero;
        });

        var context = CreateContext(
            targetUserKey: UserKey.New());

        var profileKey = ProfileKey.Parse("secondary", null);

        var profile = CreateLifecycleTestProfile(
            context,
            profileKey,
            Now.AddDays(-5));

        profile.Version = 4;

        var key = new UserProfileKey(
            context.ResourceTenant,
            context.GetTargetUserKey(),
            profileKey);

        SetupProfileLookup(f, context, profileKey, profile);

        var failure = new UAuthConcurrencyException(
            "entity_concurrency_conflict");

        if (purge)
        {
            f.ProfileStore
                .Setup(x => x.PurgeAsync(
                    key,
                    4,
                    Now,
                    It.IsAny<CancellationToken>()))
                .ThrowsAsync(failure);
        }
        else
        {
            f.ProfileStore
                .Setup(x => x.RestoreAsync(
                    key,
                    4,
                    Now,
                    It.IsAny<CancellationToken>()))
                .ThrowsAsync(failure);
        }

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeProfileAsync(context, profileKey, ct)
            : f.Sut.RestoreProfileAsync(context, profileKey, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();

        exception.Which.Should().BeSameAs(failure);

        f.ProfileStore.Verify(
            x => x.SaveAsync(
                It.IsAny<UserProfile>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.Atomic.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProfileLifecycleOperation_WhenAccessDenied_DoesNotExecuteCommand(bool purge)
    {
        var f = CreateFixture();

        var context = CreateContext(
            targetUserKey: UserKey.New());

        var profileKey = ProfileKey.Parse("secondary", null);

        f.Access
            .Setup(x => x.ExecuteAsync(
                context,
                It.IsAny<AccessCommand>(),
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(new UnauthorizedAccessException());

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeProfileAsync(context, profileKey, ct)
            : f.Sut.RestoreProfileAsync(context, profileKey, ct);

        await act.Should()
            .ThrowAsync<UnauthorizedAccessException>();

        f.Atomic.VerifyNoOtherCalls();
        f.UserRuntime.VerifyNoOtherCalls();
        f.ProfileStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProfileLifecycleOperation_WhenCancelled_DoesNotExecuteCommand(bool purge)
    {
        var f = CreateFixture();

        var context = CreateContext();

        var profileKey = ProfileKey.Parse("secondary", null);

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Func<Task> act = () => purge
            ? f.Sut.PurgeProfileAsync(
                context, profileKey, cts.Token)
            : f.Sut.RestoreProfileAsync(
                context, profileKey, cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        f.Access.VerifyNoOtherCalls();
        f.Atomic.VerifyNoOtherCalls();
        f.UserRuntime.VerifyNoOtherCalls();
        f.ProfileStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(SoftDeleteFilter.ExcludeDeleted)]
    [InlineData(SoftDeleteFilter.IncludeDeleted)]
    [InlineData(SoftDeleteFilter.OnlyDeleted)]
    public async Task GetProfilesByUserAsync_OverridesRequestedUserKeyAndPreservesQuery(SoftDeleteFilter deletionFilter)
    {
        var f = CreateFixture();

        var actor = UserKey.New();
        var target = UserKey.New();
        var unrelatedUser = UserKey.New();

        var context = CreateContext(
            actorUserKey: actor,
            targetUserKey: target);

        var lifecycle = UserLifecycle.Create(
            context.ResourceTenant,
            target,
            Now.AddDays(-10));

        var lifecycleKey = new UserLifecycleKey(
            context.ResourceTenant,
            target);

        var profileKey = ProfileKey.Parse("secondary", null);

        var query = new UserProfileQuery
        {
            UserKey = unrelatedUser,
            ProfileKey = profileKey,
            DeletionFilter = deletionFilter,
            PageNumber = 2,
            PageSize = 10,
            SortBy = "CreatedAt",
            Descending = true
        };

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                lifecycleKey,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(lifecycle);

        UserProfileQuery? capturedQuery = null;

        f.ProfileStore
            .Setup(x => x.QueryAsync(
                It.IsAny<UserProfileQuery>(),
                It.IsAny<CancellationToken>()))
            .Callback<UserProfileQuery, CancellationToken>(
                (q, _) => capturedQuery = q)
            .ReturnsAsync(new PagedResult<UserProfile>(
                Array.Empty<UserProfile>(),
                0,
                2,
                10,
                "CreatedAt",
                true));

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.GetProfilesByUserAsync(
            context, query, ct);

        capturedQuery.Should().NotBeNull();

        capturedQuery!.UserKey.Should().Be(target);
        capturedQuery.ProfileKey.Should().Be(profileKey);
        capturedQuery.DeletionFilter.Should().Be(deletionFilter);
        capturedQuery.PageNumber.Should().Be(2);
        capturedQuery.PageSize.Should().Be(10);
        capturedQuery.SortBy.Should().Be("CreatedAt");
        capturedQuery.Descending.Should().BeTrue();

        capturedQuery.Should().NotBeSameAs(query);

        // The caller-owned query must remain unchanged.
        query.UserKey.Should().Be(unrelatedUser);

        f.LifecycleStore.Verify(
            x => x.GetAsync(
                lifecycleKey,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.ProfileStore.Verify(
            x => x.QueryAsync(
                It.IsAny<UserProfileQuery>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.Atomic.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetProfilesByUserAsync_MapsDeletionStateAndPreservesPagination()
    {
        var f = CreateFixture();

        var target = UserKey.New();

        var context = CreateContext(
            targetUserKey: target);

        var lifecycle = UserLifecycle.Create(
            context.ResourceTenant,
            target,
            Now.AddDays(-100));

        var activeProfile = CreateLifecycleTestProfile(
            context,
            ProfileKey.Default);

        var deletedAt = Now.AddDays(-5);

        var deletedProfile = CreateLifecycleTestProfile(
            context,
            ProfileKey.Parse("secondary", null),
            deletedAt);

        var query = new UserProfileQuery
        {
            DeletionFilter = SoftDeleteFilter.IncludeDeleted,
            PageNumber = 2,
            PageSize = 10,
            SortBy = "CreatedAt",
            Descending = true
        };

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                new UserLifecycleKey(
                    context.ResourceTenant,
                    target),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(lifecycle);

        f.ProfileStore
            .Setup(x => x.QueryAsync(
                It.Is<UserProfileQuery>(q =>
                    q.UserKey == target &&
                    q.DeletionFilter == SoftDeleteFilter.IncludeDeleted),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PagedResult<UserProfile>(
                new[] { activeProfile, deletedProfile },
                12,
                2,
                10,
                "CreatedAt",
                true));

        var result = await f.Sut.GetProfilesByUserAsync(
            context,
            query,
            TestContext.Current.CancellationToken);

        result.Items.Should().HaveCount(2);

        result.TotalCount.Should().Be(12);
        result.PageNumber.Should().Be(2);
        result.PageSize.Should().Be(10);
        result.SortBy.Should().Be("CreatedAt");
        result.Descending.Should().BeTrue();

        var active = result.Items.Single(
            x => x.ProfileKey == ProfileKey.Default);

        active.IsDeleted.Should().BeFalse();
        active.DeletedAt.Should().BeNull();
        active.FirstName.Should().Be("Alice");
        active.LastName.Should().Be("Smith");
        active.DisplayName.Should().Be("Alice Smith");

        var deleted = result.Items.Single(
            x => x.ProfileKey == deletedProfile.ProfileKey);

        deleted.IsDeleted.Should().BeTrue();
        deleted.DeletedAt.Should().Be(deletedAt);
        deleted.FirstName.Should().Be("Alice");
        deleted.LastName.Should().Be("Smith");
        deleted.DisplayName.Should().Be("Alice Smith");

        f.Atomic.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetProfilesByUserAsync_WhenQueryIsNull_UsesDefaultQuery()
    {
        var f = CreateFixture();

        var target = UserKey.New();

        var context = CreateContext(
            targetUserKey: target);

        var lifecycle = UserLifecycle.Create(
            context.ResourceTenant,
            target,
            Now.AddDays(-10));

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                new UserLifecycleKey(
                    context.ResourceTenant,
                    target),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(lifecycle);

        var defaults = new UserProfileQuery();

        UserProfileQuery? capturedQuery = null;

        f.ProfileStore
            .Setup(x => x.QueryAsync(
                It.IsAny<UserProfileQuery>(),
                It.IsAny<CancellationToken>()))
            .Callback<UserProfileQuery, CancellationToken>(
                (q, _) => capturedQuery = q)
            .ReturnsAsync(new PagedResult<UserProfile>(
                Array.Empty<UserProfile>(),
                0,
                defaults.PageNumber,
                defaults.PageSize,
                defaults.SortBy,
                defaults.Descending));

        var result = await f.Sut.GetProfilesByUserAsync(
            context,
            null!,
            TestContext.Current.CancellationToken);

        capturedQuery.Should().NotBeNull();

        capturedQuery!.Should().BeEquivalentTo(
            defaults with
            {
                UserKey = target
            });

        capturedQuery.DeletionFilter.Should()
            .Be(SoftDeleteFilter.ExcludeDeleted);

        result.Items.Should().BeEmpty();
        result.TotalCount.Should().Be(0);
    }

    [Theory]
    [InlineData(false, SoftDeleteFilter.ExcludeDeleted)]
    [InlineData(false, SoftDeleteFilter.IncludeDeleted)]
    [InlineData(false, SoftDeleteFilter.OnlyDeleted)]
    [InlineData(true, SoftDeleteFilter.ExcludeDeleted)]
    [InlineData(true, SoftDeleteFilter.IncludeDeleted)]
    [InlineData(true, SoftDeleteFilter.OnlyDeleted)]
    public async Task GetProfilesByUserAsync_WhenOwnerUnavailable_ThrowsNotFound(bool ownerDeleted, SoftDeleteFilter deletionFilter)
    {
        var f = CreateFixture();

        var target = UserKey.New();

        var context = CreateContext(
            targetUserKey: target);

        UserLifecycle? lifecycle = null;

        if (ownerDeleted)
        {
            lifecycle = UserLifecycle.Create(
                context.ResourceTenant,
                target,
                Now.AddDays(-10));

            lifecycle.MarkDeleted(Now.AddDays(-1));
        }

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                new UserLifecycleKey(
                    context.ResourceTenant,
                    target),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(lifecycle);

        var query = new UserProfileQuery
        {
            DeletionFilter = deletionFilter
        };

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.GetProfilesByUserAsync(
            context, query, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthNotFoundException>();

        exception.Which.Code.Should().Be("user_not_found");

        f.ProfileStore.VerifyNoOtherCalls();
        f.Atomic.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetProfilesByUserAsync_WhenMultiProfileDisabled_AllowsListing()
    {
        var f = CreateFixtureWithOptions(options =>
        {
            options.UserProfile.EnableMultiProfile = false;
        });

        var target = UserKey.New();

        var context = CreateContext(
            targetUserKey: target);

        var lifecycle = UserLifecycle.Create(
            context.ResourceTenant,
            target,
            Now.AddDays(-100));

        var profileKey = ProfileKey.Parse("secondary", null);

        var deletedProfile = CreateLifecycleTestProfile(
            context,
            profileKey,
            Now.AddDays(-40));

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                new UserLifecycleKey(
                    context.ResourceTenant,
                    target),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(lifecycle);

        var query = new UserProfileQuery
        {
            DeletionFilter = SoftDeleteFilter.OnlyDeleted
        };

        f.ProfileStore
            .Setup(x => x.QueryAsync(
                It.Is<UserProfileQuery>(q =>
                    q.UserKey == target &&
                    q.DeletionFilter == SoftDeleteFilter.OnlyDeleted),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PagedResult<UserProfile>(
                new[] { deletedProfile },
                1,
                query.PageNumber,
                query.PageSize,
                query.SortBy,
                query.Descending));

        var result = await f.Sut.GetProfilesByUserAsync(
            context,
            query,
            TestContext.Current.CancellationToken);

        result.Items.Should().ContainSingle();

        var profile = result.Items.Single();

        profile.ProfileKey.Should().Be(profileKey);
        profile.IsDeleted.Should().BeTrue();
        profile.DeletedAt.Should().Be(deletedProfile.DeletedAt);
    }

    [Fact]
    public async Task GetProfilesByUserAsync_WhenAccessDenied_DoesNotAccessStores()
    {
        var f = CreateFixture();

        var context = CreateContext(
            targetUserKey: UserKey.New());

        f.Access
            .Setup(x => x.ExecuteAsync(
                context,
                It.IsAny<AccessCommand<PagedResult<UserProfileInfo>>>(),
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(new UnauthorizedAccessException());

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.GetProfilesByUserAsync(
            context,
            new UserProfileQuery(),
            ct);

        await act.Should()
            .ThrowAsync<UnauthorizedAccessException>();

        f.LifecycleStore.VerifyNoOtherCalls();
        f.ProfileStore.VerifyNoOtherCalls();
        f.Atomic.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetProfilesByUserAsync_WhenCancelled_DoesNotAccessStores()
    {
        var f = CreateFixture();

        var context = CreateContext();

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var act = () => f.Sut.GetProfilesByUserAsync(
            context,
            new UserProfileQuery(),
            cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        f.Access.VerifyNoOtherCalls();
        f.LifecycleStore.VerifyNoOtherCalls();
        f.ProfileStore.VerifyNoOtherCalls();
        f.Atomic.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false, false, false)]
    [InlineData(false, true, true)]
    [InlineData(true, false, false)]
    [InlineData(true, true, true)]
    public async Task RestoreUserIdentifierAsync_WhenValid_RestoresExpectedIdentifier(bool admin, bool isPrimary, bool isVerified)
    {
        var f = CreateIdentifierLifecycleFixture(options =>
        {
            options.Identifiers.Behavior.RequireEmailVerification = true;
        });

        var target = UserKey.New();

        var context = CreateContext(
            actorUserKey: admin ? UserKey.New() : target,
            targetUserKey: target);

        var identifier = CreateLifecycleTestIdentifier(
            context,
            isPrimary: isPrimary,
            isVerified: isVerified,
            deletedAt: Now.AddDays(-5));

        identifier.Version = 7;

        SetupIdentifierLifecycleLookup(f, identifier);
        SetupIdentifierRestoreCandidates(f, context);
        SetupIdentifierRestoreUniqueness(f, identifier);

        f.IdentifierStore
            .Setup(x => x.RestoreAsync(
                identifier.Id,
                7,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var original = identifier.Snapshot();

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.RestoreUserIdentifierAsync(
            context, identifier.Id, ct);

        f.IdentifierStore.Verify(
            x => x.RestoreAsync(
                identifier.Id,
                7,
                Now,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.Atomic.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                UAuthAtomicRequirement.Serializable,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.Access.Verify(
            x => x.ExecuteAsync(
                context,
                It.IsAny<AccessCommand>(),
                ct),
            Times.Once);

        identifier.Should().BeEquivalentTo(original);

        f.SessionStore.VerifyNoOtherCalls();
        f.RefreshTokenStore.VerifyNoOtherCalls();
        f.ProfileStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task IdentifierLifecycleOperation_WhenOverrideDisabled_ThrowsConflict(bool purge, bool admin)
    {
        var f = CreateIdentifierLifecycleFixture(options =>
        {
            options.Identifiers.Behavior.AllowUserOverride = admin;
            options.Identifiers.Behavior.AllowAdminOverride = !admin;
        });

        var target = UserKey.New();

        var context = CreateContext(
            actorUserKey: admin ? UserKey.New() : target,
            targetUserKey: target);

        var id = Guid.NewGuid();

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeUserIdentifierAsync(context, id, ct)
            : f.Sut.RestoreUserIdentifierAsync(context, id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should().Be(
            admin
                ? "admin_override_not_allowed"
                : "user_override_not_allowed");

        f.IdentifierStore.VerifyNoOtherCalls();
        f.UserRuntime.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task IdentifierLifecycleOperation_WhenIdentifierMissingOrForeign_ThrowsNotFound(bool purge, bool foreignOwner)
    {
        var f = CreateIdentifierLifecycleFixture();

        var context = CreateContext(
            actorUserKey: UserKey.New(),
            targetUserKey: UserKey.New());

        var identifier = CreateLifecycleTestIdentifier(
            context,
            deletedAt: Now.AddDays(-40),
            owner: UserKey.New());

        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                identifier.Id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                foreignOwner ? identifier : null);

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeUserIdentifierAsync(
                context, identifier.Id, ct)
            : f.Sut.RestoreUserIdentifierAsync(
                context, identifier.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthIdentifierNotFoundException>();

        exception.Which.Code.Should().Be("identifier_not_found");

        VerifyNoIdentifierLifecycleWrites(f);

        f.IdentifierStore.Verify(
            x => x.GetByUserAsync(
                It.IsAny<UserKey>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IdentifierLifecycleOperation_WhenIdentifierIsNotDeleted_ThrowsConflict(bool purge)
    {
        var f = CreateIdentifierLifecycleFixture(options =>
        {
            options.SoftDelete.MinimumPurgeAge = TimeSpan.Zero;
        });

        var context = CreateContext();

        var identifier = CreateLifecycleTestIdentifier(context);

        SetupIdentifierLifecycleLookup(f, identifier);

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeUserIdentifierAsync(
                context, identifier.Id, ct)
            : f.Sut.RestoreUserIdentifierAsync(
                context, identifier.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should().Be("entity_not_deleted");

        VerifyNoIdentifierLifecycleWrites(f);

        f.IdentifierStore.Verify(
            x => x.GetByUserAsync(
                It.IsAny<UserKey>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Theory]
    [InlineData(UserIdentifierType.Username, "multiple_usernames_not_allowed")]
    [InlineData(UserIdentifierType.Email, "multiple_emails_not_allowed")]
    [InlineData(UserIdentifierType.Phone, "multiple_phones_not_allowed")]
    public async Task RestoreUserIdentifierAsync_WhenMultipleIdentifiersNotAllowed_ThrowsValidation(UserIdentifierType type, string expectedCode)
    {
        var f = CreateIdentifierLifecycleFixture(options =>
        {
            options.Identifiers.Behavior.AllowMultipleUsernames = false;
            options.Identifiers.Behavior.AllowMultipleEmail = false;
            options.Identifiers.Behavior.AllowMultiplePhone = false;
        });

        var context = CreateContext();

        var values = type switch
        {
            UserIdentifierType.Username =>
                ("alice", "alice2"),

            UserIdentifierType.Email =>
                ("alice@example.com", "alice2@example.com"),

            UserIdentifierType.Phone =>
                ("+905551111111", "+905552222222"),

            _ => throw new ArgumentOutOfRangeException(nameof(type))
        };

        var deleted = CreateLifecycleTestIdentifier(
            context,
            type,
            values.Item1,
            deletedAt: Now.AddDays(-5));

        var existing = CreateLifecycleTestIdentifier(
            context,
            type,
            values.Item2);

        SetupIdentifierLifecycleLookup(f, deleted);
        SetupIdentifierRestoreCandidates(f, context, existing);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.RestoreUserIdentifierAsync(
            context, deleted.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthValidationException>();

        exception.Which.Code.Should().Be(expectedCode);

        VerifyNoIdentifierLifecycleWrites(f);

        f.IdentifierStore.Verify(
            x => x.ExistsAsync(
                It.IsAny<IdentifierExistenceQuery>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task RestoreUserIdentifierAsync_WhenTotalLimitReached_ThrowsValidation()
    {
        var f = CreateIdentifierLifecycleFixture(options =>
        {
            options.Identifiers.Behavior.MaxIdentifiersPerUser = 2;
        });

        var context = CreateContext();

        var deleted = CreateLifecycleTestIdentifier(
            context,
            deletedAt: Now.AddDays(-5));

        var username = CreateLifecycleTestIdentifier(
            context,
            UserIdentifierType.Username,
            "alice");

        var phone = CreateLifecycleTestIdentifier(
            context,
            UserIdentifierType.Phone,
            "+905551111111");

        SetupIdentifierLifecycleLookup(f, deleted);

        SetupIdentifierRestoreCandidates(
            f, context, username, phone);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.RestoreUserIdentifierAsync(
            context, deleted.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthIdentifierValidationException>();

        exception.Which.Code.Should()
            .Be("identifier_total_limit_exceeded");

        VerifyNoIdentifierLifecycleWrites(f);
    }

    [Fact]
    public async Task RestoreUserIdentifierAsync_WhenTypeLimitReached_ThrowsValidation()
    {
        var f = CreateIdentifierLifecycleFixture(options =>
        {
            options.Identifiers.Behavior
                .MaxIdentifiersPerType[UserIdentifierType.Email] = 2;
        });

        var context = CreateContext();

        var deleted = CreateLifecycleTestIdentifier(
            context,
            value: "old@example.com",
            deletedAt: Now.AddDays(-5));

        var first = CreateLifecycleTestIdentifier(
            context,
            value: "first@example.com");

        var second = CreateLifecycleTestIdentifier(
            context,
            value: "second@example.com");

        SetupIdentifierLifecycleLookup(f, deleted);

        SetupIdentifierRestoreCandidates(
            f, context, first, second);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.RestoreUserIdentifierAsync(
            context, deleted.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthIdentifierValidationException>();

        exception.Which.Code.Should()
            .Be("identifier_type_limit_exceeded");

        VerifyNoIdentifierLifecycleWrites(f);
    }

    [Fact]
    public async Task RestoreUserIdentifierAsync_IgnoresDeletedIdentifiersWhenEvaluatingPolicies()
    {
        var f = CreateIdentifierLifecycleFixture(options =>
        {
            var behavior = options.Identifiers.Behavior;

            behavior.AllowMultipleEmail = false;
            behavior.MaxIdentifiersPerUser = 2;
            behavior.MaxIdentifiersPerType[UserIdentifierType.Email] = 1;
        });

        var context = CreateContext();

        var target = CreateLifecycleTestIdentifier(
            context,
            value: "target@example.com",
            isPrimary: true,
            deletedAt: Now.AddDays(-5));

        var deletedPrimary = CreateLifecycleTestIdentifier(
            context,
            value: "previous@example.com",
            isPrimary: true,
            deletedAt: Now.AddDays(-10));

        var activeUsername = CreateLifecycleTestIdentifier(
            context,
            UserIdentifierType.Username,
            "alice",
            isPrimary: true);

        SetupIdentifierLifecycleLookup(f, target);

        SetupIdentifierRestoreCandidates(
            f,
            context,
            target,
            deletedPrimary,
            activeUsername);

        SetupIdentifierRestoreUniqueness(f, target);

        f.IdentifierStore
            .Setup(x => x.RestoreAsync(
                target.Id,
                target.Version,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await f.Sut.RestoreUserIdentifierAsync(
            context,
            target.Id,
            TestContext.Current.CancellationToken);

        f.IdentifierStore.Verify(
            x => x.RestoreAsync(
                target.Id,
                target.Version,
                Now,
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task RestoreUserIdentifierAsync_WhenAnotherPrimaryExists_ThrowsConflict()
    {
        var f = CreateIdentifierLifecycleFixture();

        var context = CreateContext();

        var deleted = CreateLifecycleTestIdentifier(
            context,
            value: "old@example.com",
            isPrimary: true,
            deletedAt: Now.AddDays(-5));

        var current = CreateLifecycleTestIdentifier(
            context,
            value: "current@example.com",
            isPrimary: true);

        SetupIdentifierLifecycleLookup(f, deleted);

        SetupIdentifierRestoreCandidates(
            f, context, current);

        var original = current.Snapshot();

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.RestoreUserIdentifierAsync(
            context, deleted.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthIdentifierConflictException>();

        exception.Which.Code.Should()
            .Be("identifier_primary_conflict");

        VerifyNoIdentifierLifecycleWrites(f);

        current.Should().BeEquivalentTo(original);

        f.IdentifierStore.Verify(
            x => x.SetPrimaryAsync(
                It.IsAny<Guid>(),
                It.IsAny<long>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Theory]
    [InlineData(UserIdentifierType.Email, "alice@example.com", "email_verification_required")]
    [InlineData(UserIdentifierType.Phone, "+905551111111", "phone_verification_required")]
    public async Task RestoreUserIdentifierAsync_WhenPrimaryIdentifierIsUnverified_ThrowsValidation(UserIdentifierType type, string value, string expectedCode)
    {
        var f = CreateIdentifierLifecycleFixture(options =>
        {
            options.Identifiers.Behavior.RequireEmailVerification = true;
            options.Identifiers.Behavior.RequirePhoneVerification = true;
        });

        var context = CreateContext();

        var identifier = CreateLifecycleTestIdentifier(
            context,
            type,
            value,
            isPrimary: true,
            isVerified: false,
            deletedAt: Now.AddDays(-5));

        SetupIdentifierLifecycleLookup(f, identifier);
        SetupIdentifierRestoreCandidates(f, context);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.RestoreUserIdentifierAsync(
            context, identifier.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthValidationException>();

        exception.Which.Code.Should().Be(expectedCode);

        VerifyNoIdentifierLifecycleWrites(f);
    }

    [Theory]
    [InlineData(true, false, "identifier_already_exists_for_user")]
    [InlineData(false, true, "identifier_already_exists")]
    public async Task RestoreUserIdentifierAsync_WhenUniquenessConflictExists_ThrowsConflict(bool withinUserExists, bool tenantExists, string expectedCode)
    {
        var f = CreateIdentifierLifecycleFixture();

        var context = CreateContext();

        var identifier = CreateLifecycleTestIdentifier(
            context,
            deletedAt: Now.AddDays(-5));

        SetupIdentifierLifecycleLookup(f, identifier);
        SetupIdentifierRestoreCandidates(f, context);

        SetupIdentifierRestoreUniqueness(
            f,
            identifier,
            withinUserExists,
            tenantExists);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.RestoreUserIdentifierAsync(
            context, identifier.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthIdentifierConflictException>();

        exception.Which.Code.Should().Be(expectedCode);

        VerifyNoIdentifierLifecycleWrites(f);

        var withinUserQuery = new IdentifierExistenceQuery(
            identifier.Type,
            identifier.NormalizedValue,
            IdentifierExistenceScope.WithinUser,
            UserKey: identifier.UserKey,
            ExcludeIdentifierId: identifier.Id);

        var tenantQuery = new IdentifierExistenceQuery(
            identifier.Type,
            identifier.NormalizedValue,
            IdentifierExistenceScope.TenantAny,
            UserKey: null,
            ExcludeIdentifierId: identifier.Id);

        f.IdentifierStore.Verify(
            x => x.ExistsAsync(
                withinUserQuery,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.IdentifierStore.Verify(
            x => x.ExistsAsync(
                tenantQuery,
                It.IsAny<CancellationToken>()),
            withinUserExists ? Times.Never() : Times.Once());
    }

    [Theory]
    [InlineData(UniquenessScope.WithinUser, 2, 0)]
    [InlineData(UniquenessScope.Tenant, 1, 1)]
    public async Task RestoreUserIdentifierAsync_UsesConfiguredUniquenessScope(UniquenessScope scope, int expectedWithinUserCalls, int expectedTenantCalls)
    {
        var f = CreateIdentifierLifecycleFixture(options =>
        {
            options.Identifiers.Uniqueness.Email = scope;
        });

        var context = CreateContext();

        var identifier = CreateLifecycleTestIdentifier(
            context,
            deletedAt: Now.AddDays(-5));

        SetupIdentifierLifecycleLookup(f, identifier);
        SetupIdentifierRestoreCandidates(f, context);
        SetupIdentifierRestoreUniqueness(f, identifier);

        f.IdentifierStore
            .Setup(x => x.RestoreAsync(
                identifier.Id,
                identifier.Version,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await f.Sut.RestoreUserIdentifierAsync(
            context,
            identifier.Id,
            TestContext.Current.CancellationToken);

        var withinUserQuery = new IdentifierExistenceQuery(
            identifier.Type,
            identifier.NormalizedValue,
            IdentifierExistenceScope.WithinUser,
            UserKey: identifier.UserKey,
            ExcludeIdentifierId: identifier.Id);

        var tenantQuery = new IdentifierExistenceQuery(
            identifier.Type,
            identifier.NormalizedValue,
            IdentifierExistenceScope.TenantAny,
            UserKey: null,
            ExcludeIdentifierId: identifier.Id);

        f.IdentifierStore.Verify(
            x => x.ExistsAsync(
                withinUserQuery,
                It.IsAny<CancellationToken>()),
            Times.Exactly(expectedWithinUserCalls));

        f.IdentifierStore.Verify(
            x => x.ExistsAsync(
                tenantQuery,
                It.IsAny<CancellationToken>()),
            Times.Exactly(expectedTenantCalls));

        f.IdentifierStore.Verify(
            x => x.RestoreAsync(
                identifier.Id,
                identifier.Version,
                Now,
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Theory]
    [InlineData(false, 0)]
    [InlineData(true, 0)]
    [InlineData(false, 30)]
    [InlineData(true, 30)]
    public async Task PurgeUserIdentifierAsync_WhenRetentionBoundaryReached_PurgesIdentifier(bool isPrimary, int minimumAgeDays)
    {
        var minimumAge = TimeSpan.FromDays(minimumAgeDays);

        var f = CreateIdentifierLifecycleFixture(options =>
        {
            options.SoftDelete.MinimumPurgeAge = minimumAge;
        });

        var context = CreateContext(
            actorUserKey: UserKey.New(),
            targetUserKey: UserKey.New());

        var cutoff = Now - minimumAge;

        var identifier = CreateLifecycleTestIdentifier(
            context,
            isPrimary: isPrimary,
            deletedAt: cutoff);

        identifier.Version = 9;

        SetupIdentifierLifecycleLookup(f, identifier);

        f.IdentifierStore
            .Setup(x => x.PurgeAsync(
                identifier.Id,
                9,
                cutoff,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.PurgeUserIdentifierAsync(
            context, identifier.Id, ct);

        f.IdentifierStore.Verify(
            x => x.GetByIdAsync(
                identifier.Id,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.IdentifierStore.Verify(
            x => x.PurgeAsync(
                identifier.Id,
                9,
                cutoff,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.Atomic.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.Access.Verify(
            x => x.ExecuteAsync(
                context,
                It.IsAny<AccessCommand>(),
                ct),
            Times.Once);

        f.IdentifierStore.VerifyNoOtherCalls();

        f.SessionStore.VerifyNoOtherCalls();
        f.RefreshTokenStore.VerifyNoOtherCalls();
        f.ProfileStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(29)]
    public async Task PurgeUserIdentifierAsync_WhenRetentionPeriodNotElapsed_ThrowsConflict(int deletedDaysAgo)
    {
        var f = CreateIdentifierLifecycleFixture(options =>
        {
            options.SoftDelete.MinimumPurgeAge =
                TimeSpan.FromDays(30);
        });

        var context = CreateContext();

        var identifier = CreateLifecycleTestIdentifier(
            context,
            deletedAt: Now.AddDays(-deletedDaysAgo));

        SetupIdentifierLifecycleLookup(f, identifier);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.PurgeUserIdentifierAsync(
            context, identifier.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should()
            .Be("purge_retention_period_not_elapsed");

        VerifyNoIdentifierLifecycleWrites(f);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task IdentifierLifecycleOperation_WhenOwnerUnavailable_DoesNotAccessIdentifierStore(bool purge, bool ownerDeleted)
    {
        var f = CreateIdentifierLifecycleFixture();

        var target = UserKey.New();

        var context = CreateContext(
            actorUserKey: UserKey.New(),
            targetUserKey: target);

        f.UserRuntime
            .Setup(x => x.GetAsync(
                context.ResourceTenant,
                target,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(ownerDeleted
                ? new UserRuntimeRecord
                {
                    UserKey = target,
                    Exists = true,
                    IsDeleted = true,
                    IsActive = false,
                    CanAuthenticate = false,
                    SecurityVersion = 1
                }
                : null);

        var id = Guid.NewGuid();

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeUserIdentifierAsync(context, id, ct)
            : f.Sut.RestoreUserIdentifierAsync(context, id, ct);

        await act.Should()
            .ThrowAsync<UAuthException>();

        f.UserRuntime.Verify(
            x => x.GetAsync(
                context.ResourceTenant,
                target,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.IdentifierStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IdentifierLifecycleOperation_WhenStoreReportsConcurrencyConflict_PropagatesFailure(bool purge)
    {
        var f = CreateIdentifierLifecycleFixture(options =>
        {
            options.SoftDelete.MinimumPurgeAge = TimeSpan.Zero;
        });

        var context = CreateContext();

        var identifier = CreateLifecycleTestIdentifier(
            context,
            deletedAt: Now.AddDays(-5));

        identifier.Version = 4;

        SetupIdentifierLifecycleLookup(f, identifier);

        var failure = new UAuthConcurrencyException(
            "entity_concurrency_conflict");

        if (purge)
        {
            f.IdentifierStore
                .Setup(x => x.PurgeAsync(
                    identifier.Id,
                    4,
                    Now,
                    It.IsAny<CancellationToken>()))
                .ThrowsAsync(failure);
        }
        else
        {
            SetupIdentifierRestoreCandidates(f, context);
            SetupIdentifierRestoreUniqueness(f, identifier);

            f.IdentifierStore
                .Setup(x => x.RestoreAsync(
                    identifier.Id,
                    4,
                    Now,
                    It.IsAny<CancellationToken>()))
                .ThrowsAsync(failure);
        }

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeUserIdentifierAsync(
                context, identifier.Id, ct)
            : f.Sut.RestoreUserIdentifierAsync(
                context, identifier.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();

        exception.Which.Should().BeSameAs(failure);

        f.IdentifierStore.Verify(
            x => x.SaveAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IdentifierLifecycleOperation_WhenAccessDenied_DoesNotExecuteCommand(bool purge)
    {
        var f = CreateIdentifierLifecycleFixture();

        var context = CreateContext();

        f.Access
            .Setup(x => x.ExecuteAsync(
                context,
                It.IsAny<AccessCommand>(),
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(new UnauthorizedAccessException());

        var id = Guid.NewGuid();

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeUserIdentifierAsync(context, id, ct)
            : f.Sut.RestoreUserIdentifierAsync(context, id, ct);

        await act.Should()
            .ThrowAsync<UnauthorizedAccessException>();

        f.Atomic.VerifyNoOtherCalls();
        f.UserRuntime.VerifyNoOtherCalls();
        f.IdentifierStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IdentifierLifecycleOperation_WhenCancelled_DoesNotExecuteCommand(bool purge)
    {
        var f = CreateIdentifierLifecycleFixture();

        var context = CreateContext();

        var id = Guid.NewGuid();

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Func<Task> act = () => purge
            ? f.Sut.PurgeUserIdentifierAsync(context, id, cts.Token)
            : f.Sut.RestoreUserIdentifierAsync(context, id, cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        f.Access.VerifyNoOtherCalls();
        f.Atomic.VerifyNoOtherCalls();
        f.UserRuntime.VerifyNoOtherCalls();
        f.IdentifierStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(SoftDeleteFilter.ExcludeDeleted)]
    [InlineData(SoftDeleteFilter.IncludeDeleted)]
    [InlineData(SoftDeleteFilter.OnlyDeleted)]
    public async Task GetIdentifiersByUserAsync_OverridesRequestedUserKeyAndPreservesQuery(SoftDeleteFilter deletionFilter)
    {
        var f = CreateFixture();

        var actor = UserKey.New();
        var target = UserKey.New();
        var unrelatedUser = UserKey.New();

        var context = CreateContext(
            actorUserKey: actor,
            targetUserKey: target);

        var query = new UserIdentifierQuery
        {
            UserKey = unrelatedUser,
            DeletionFilter = deletionFilter,
            PageNumber = 2,
            PageSize = 10,
            SortBy = "CreatedAt",
            Descending = true
        };

        UserIdentifierQuery? capturedQuery = null;

        f.IdentifierStore
            .Setup(x => x.QueryAsync(
                It.IsAny<UserIdentifierQuery>(),
                It.IsAny<CancellationToken>()))
            .Callback<UserIdentifierQuery, CancellationToken>(
                (q, _) => capturedQuery = q)
            .ReturnsAsync(new PagedResult<UserIdentifier>(
                Array.Empty<UserIdentifier>(),
                0,
                2,
                10,
                "CreatedAt",
                true));

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.GetIdentifiersByUserAsync(
            context, query, ct);

        capturedQuery.Should().NotBeNull();

        capturedQuery!.UserKey.Should().Be(target);
        capturedQuery.DeletionFilter.Should().Be(deletionFilter);
        capturedQuery.PageNumber.Should().Be(2);
        capturedQuery.PageSize.Should().Be(10);
        capturedQuery.SortBy.Should().Be("CreatedAt");
        capturedQuery.Descending.Should().BeTrue();

        capturedQuery.Should().NotBeSameAs(query);

        // The caller-owned query must remain unchanged.
        query.UserKey.Should().Be(unrelatedUser);

        f.UserRuntime.Verify(
            x => x.GetAsync(
                context.ResourceTenant,
                target,
                ct),
            Times.Once);

        f.IdentifierStore.Verify(
            x => x.QueryAsync(
                It.IsAny<UserIdentifierQuery>(),
                ct),
            Times.Once);

        f.Access.Verify(
            x => x.ExecuteAsync(
                context,
                It.IsAny<AccessCommand<PagedResult<UserIdentifierInfo>>>(),
                ct),
            Times.Once);

        f.IdentifierStore.VerifyNoOtherCalls();
        f.Atomic.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetIdentifiersByUserAsync_MapsIdentifierStateAndPreservesPagination()
    {
        var f = CreateFixture();

        var target = UserKey.New();

        var context = CreateContext(
            targetUserKey: target);

        var active = CreateLifecycleTestIdentifier(
            context,
            value: "active@example.com",
            isPrimary: true,
            isVerified: true);

        active.Version = 3;

        var deleted = CreateLifecycleTestIdentifier(
            context,
            value: "deleted@example.com",
            isPrimary: false,
            isVerified: true,
            deletedAt: Now.AddDays(-5));

        deleted.Version = 7;

        var query = new UserIdentifierQuery
        {
            DeletionFilter = SoftDeleteFilter.IncludeDeleted,
            PageNumber = 2,
            PageSize = 10,
            SortBy = "CreatedAt",
            Descending = true
        };

        f.IdentifierStore
            .Setup(x => x.QueryAsync(
                It.Is<UserIdentifierQuery>(q =>
                    q.UserKey == target &&
                    q.DeletionFilter == SoftDeleteFilter.IncludeDeleted),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PagedResult<UserIdentifier>(
                new[] { active, deleted },
                12,
                2,
                10,
                "CreatedAt",
                true));

        var result = await f.Sut.GetIdentifiersByUserAsync(
            context,
            query,
            TestContext.Current.CancellationToken);

        result.Items.Should().HaveCount(2);

        result.TotalCount.Should().Be(12);
        result.PageNumber.Should().Be(2);
        result.PageSize.Should().Be(10);
        result.SortBy.Should().Be("CreatedAt");
        result.Descending.Should().BeTrue();

        result.Items.Select(x => x.Id).Should().Equal(
            active.Id,
            deleted.Id);

        foreach (var entity in new[] { active, deleted })
        {
            var dto = result.Items.Single(x => x.Id == entity.Id);

            dto.Id.Should().Be(entity.Id);
            dto.Type.Should().Be(entity.Type);
            dto.Value.Should().Be(entity.Value);
            dto.NormalizedValue.Should().Be(entity.NormalizedValue);

            dto.IsPrimary.Should().Be(entity.IsPrimary);
            dto.IsVerified.Should().Be(entity.IsVerified);

            dto.CreatedAt.Should().Be(entity.CreatedAt);
            dto.VerifiedAt.Should().Be(entity.VerifiedAt);

            dto.DeletedAt.Should().Be(entity.DeletedAt);
            dto.IsDeleted.Should().Be(entity.IsDeleted);

            dto.Version.Should().Be(entity.Version);
        }

        result.Items.Single(x => x.Id == active.Id)
            .IsDeleted.Should().BeFalse();

        result.Items.Single(x => x.Id == deleted.Id)
            .IsDeleted.Should().BeTrue();

        f.Atomic.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetIdentifiersByUserAsync_WhenQueryIsNull_UsesDefaultQuery()
    {
        var f = CreateFixture();

        var target = UserKey.New();

        var context = CreateContext(
            targetUserKey: target);

        var defaults = new UserIdentifierQuery();

        UserIdentifierQuery? capturedQuery = null;

        f.IdentifierStore
            .Setup(x => x.QueryAsync(
                It.IsAny<UserIdentifierQuery>(),
                It.IsAny<CancellationToken>()))
            .Callback<UserIdentifierQuery, CancellationToken>(
                (q, _) => capturedQuery = q)
            .ReturnsAsync(new PagedResult<UserIdentifier>(
                Array.Empty<UserIdentifier>(),
                0,
                defaults.PageNumber,
                defaults.PageSize,
                defaults.SortBy,
                defaults.Descending));

        var result = await f.Sut.GetIdentifiersByUserAsync(
            context,
            null!,
            TestContext.Current.CancellationToken);

        capturedQuery.Should().NotBeNull();

        capturedQuery!.Should().BeEquivalentTo(
            defaults with
            {
                UserKey = target
            });

        capturedQuery.DeletionFilter.Should()
            .Be(SoftDeleteFilter.ExcludeDeleted);

        result.Items.Should().BeEmpty();
        result.TotalCount.Should().Be(0);

        f.Atomic.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false, SoftDeleteFilter.ExcludeDeleted)]
    [InlineData(false, SoftDeleteFilter.IncludeDeleted)]
    [InlineData(false, SoftDeleteFilter.OnlyDeleted)]
    [InlineData(true, SoftDeleteFilter.ExcludeDeleted)]
    [InlineData(true, SoftDeleteFilter.IncludeDeleted)]
    [InlineData(true, SoftDeleteFilter.OnlyDeleted)]
    public async Task GetIdentifiersByUserAsync_WhenOwnerUnavailable_DoesNotAccessIdentifierStore(bool ownerDeleted, SoftDeleteFilter deletionFilter)
    {
        var f = CreateFixture();

        var target = UserKey.New();

        var context = CreateContext(
            actorUserKey: UserKey.New(),
            targetUserKey: target);

        f.UserRuntime
            .Setup(x => x.GetAsync(
                context.ResourceTenant,
                target,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(ownerDeleted
                ? new UserRuntimeRecord
                {
                    UserKey = target,
                    Exists = true,
                    IsDeleted = true,
                    IsActive = false,
                    CanAuthenticate = false,
                    SecurityVersion = 1
                }
                : null);

        var query = new UserIdentifierQuery
        {
            DeletionFilter = deletionFilter
        };

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.GetIdentifiersByUserAsync(
            context, query, ct);

        await act.Should()
            .ThrowAsync<UAuthException>();

        f.UserRuntime.Verify(
            x => x.GetAsync(
                context.ResourceTenant,
                target,
                ct),
            Times.Once);

        f.IdentifierStore.VerifyNoOtherCalls();
        f.Atomic.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetIdentifiersByUserAsync_WhenOwnerIsSuspended_AllowsListing()
    {
        var f = CreateFixture();

        var target = UserKey.New();

        var context = CreateContext(
            actorUserKey: UserKey.New(),
            targetUserKey: target);

        f.UserRuntime
            .Setup(x => x.GetAsync(
                context.ResourceTenant,
                target,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UserRuntimeRecord
            {
                UserKey = target,
                Exists = true,
                IsDeleted = false,
                IsActive = false,
                CanAuthenticate = false,
                SecurityVersion = 2
            });

        var identifier = CreateLifecycleTestIdentifier(
            context,
            isPrimary: true,
            isVerified: true);

        var query = new UserIdentifierQuery();

        f.IdentifierStore
            .Setup(x => x.QueryAsync(
                It.Is<UserIdentifierQuery>(q =>
                    q.UserKey == target),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PagedResult<UserIdentifier>(
                new[] { identifier },
                1,
                query.PageNumber,
                query.PageSize,
                query.SortBy,
                query.Descending));

        var result = await f.Sut.GetIdentifiersByUserAsync(
            context,
            query,
            TestContext.Current.CancellationToken);

        result.Items.Should().ContainSingle();

        result.Items.Single().Id.Should().Be(identifier.Id);

        f.IdentifierStore.Verify(
            x => x.QueryAsync(
                It.Is<UserIdentifierQuery>(q =>
                    q.UserKey == target),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task GetIdentifiersByUserAsync_WhenOnlyDeletedRequested_PreservesDeletedItems()
    {
        var f = CreateFixture();

        var context = CreateContext();

        var deletedAt = Now.AddDays(-40);

        var identifier = CreateLifecycleTestIdentifier(
            context,
            isPrimary: true,
            isVerified: true,
            deletedAt: deletedAt);

        var query = new UserIdentifierQuery
        {
            DeletionFilter = SoftDeleteFilter.OnlyDeleted
        };

        f.IdentifierStore
            .Setup(x => x.QueryAsync(
                It.Is<UserIdentifierQuery>(q =>
                    q.UserKey == context.GetTargetUserKey() &&
                    q.DeletionFilter == SoftDeleteFilter.OnlyDeleted),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new PagedResult<UserIdentifier>(
                new[] { identifier },
                1,
                query.PageNumber,
                query.PageSize,
                query.SortBy,
                query.Descending));

        var result = await f.Sut.GetIdentifiersByUserAsync(
            context,
            query,
            TestContext.Current.CancellationToken);

        result.Items.Should().ContainSingle();
        result.TotalCount.Should().Be(1);

        var dto = result.Items.Single();

        dto.Id.Should().Be(identifier.Id);
        dto.IsDeleted.Should().BeTrue();
        dto.DeletedAt.Should().Be(deletedAt);

        dto.IsPrimary.Should().BeTrue();
        dto.IsVerified.Should().BeTrue();
        dto.VerifiedAt.Should().Be(identifier.VerifiedAt);

        f.Atomic.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetIdentifiersByUserAsync_WhenAccessDenied_DoesNotAccessStores()
    {
        var f = CreateFixture();

        var context = CreateContext(
            actorUserKey: UserKey.New(),
            targetUserKey: UserKey.New());

        f.Access
            .Setup(x => x.ExecuteAsync(
                context,
                It.IsAny<AccessCommand<PagedResult<UserIdentifierInfo>>>(),
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(new UnauthorizedAccessException());

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.GetIdentifiersByUserAsync(
            context,
            new UserIdentifierQuery
            {
                DeletionFilter = SoftDeleteFilter.IncludeDeleted
            },
            ct);

        await act.Should()
            .ThrowAsync<UnauthorizedAccessException>();

        f.UserRuntime.VerifyNoOtherCalls();
        f.IdentifierStore.VerifyNoOtherCalls();
        f.LifecycleStore.VerifyNoOtherCalls();
        f.Atomic.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetIdentifiersByUserAsync_WhenCancelled_DoesNotExecuteCommand()
    {
        var f = CreateFixture();

        var context = CreateContext();

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var act = () => f.Sut.GetIdentifiersByUserAsync(
            context,
            new UserIdentifierQuery(),
            cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        f.Access.VerifyNoOtherCalls();
        f.UserRuntime.VerifyNoOtherCalls();
        f.IdentifierStore.VerifyNoOtherCalls();
        f.Atomic.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task GetIdentifiersByUserAsync_WhenStoreFails_PropagatesFailure()
    {
        var f = CreateFixture();

        var context = CreateContext();

        var failure = new InvalidOperationException(
            "simulated_identifier_query_failure");

        f.IdentifierStore
            .Setup(x => x.QueryAsync(
                It.IsAny<UserIdentifierQuery>(),
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(failure);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.GetIdentifiersByUserAsync(
            context,
            new UserIdentifierQuery(),
            ct);

        var exception = await act.Should()
            .ThrowAsync<InvalidOperationException>();

        exception.Which.Should().BeSameAs(failure);

        f.IdentifierStore.Verify(
            x => x.QueryAsync(
                It.IsAny<UserIdentifierQuery>(),
                ct),
            Times.Once);

        f.IdentifierStore.VerifyNoOtherCalls();
        f.Atomic.VerifyNoOtherCalls();
    }

    // ============================================================
    // Helpers
    // ============================================================

    [Fact]
    public async Task Status_events_follow_the_winning_version_and_ignore_repeated_requests()
    {
        var observed = new List<IAuthEventContext>();
        var f = CreateFixtureWithOptions(options => CaptureEvents(options, observed));
        var user = UserKey.New();
        var context = CreateContext(targetUserKey: user, action: UAuthActions.Users.ChangeStatusAdmin);
        var key = new UserLifecycleKey(context.ResourceTenant, user);
        var actual = new InMemoryUserLifecycleStore(new TenantExecutionContext(key.Tenant),
            new InMemoryAtomicContextAccessor(), new UAuthPaginationOptions());
        var ct = TestContext.Current.CancellationToken;
        await actual.AddAsync(UserLifecycle.Create(key.Tenant, user, Now), ct);
        var gate = new AsyncOperationGate("first account version", TimeSpan.FromSeconds(10));
        var reads = 0;
        f.LifecycleStore.Setup(x => x.GetAsync(key, It.IsAny<CancellationToken>()))
            .Returns(async (UserLifecycleKey target, CancellationToken token) =>
            {
                var snapshot = await actual.GetAsync(target, token);
                if (Interlocked.Increment(ref reads) == 1)
                    await gate.ReachAsync(token);
                return snapshot;
            });
        f.LifecycleStore.Setup(x => x.SaveAsync(It.IsAny<UserLifecycle>(), It.IsAny<long>(), It.IsAny<CancellationToken>()))
            .Returns((UserLifecycle account, long version, CancellationToken token) => actual.SaveAsync(account, version, token));

        var suspend = new ChangeUserStatusAdminRequest { NewStatus = AdminAssignableUserStatus.Disabled };
        var first = f.Sut.ChangeUserStatusAsync(context, suspend, ct);
        try
        {
            await gate.WaitUntilReachedAsync(ct);
            Assert.True((await f.Sut.ChangeUserStatusAsync(context, suspend, ct)).IsSuccess);
        }
        finally
        {
            gate.Release();
            await Assert.ThrowsAsync<UAuthConcurrencyException>(() => first);
        }

        await f.Sut.ChangeUserStatusAsync(context, suspend, ct);
        var activate = new ChangeUserStatusAdminRequest { NewStatus = AdminAssignableUserStatus.Active };
        await f.Sut.ChangeUserStatusAsync(context, activate, ct);
        await f.Sut.ChangeUserStatusAsync(context, activate, ct);

        Assert.Collection(observed,
            item => Assert.Equal(user, Assert.IsType<AccountDisabledContext>(item).SubjectUserKey),
            item => Assert.Equal(user, Assert.IsType<AccountEnabledContext>(item).SubjectUserKey));
        Assert.NotEqual(observed[0].Metadata.EventId, observed[1].Metadata.EventId);
    }

    private static void CaptureEvents(UAuthServerOptions options, List<IAuthEventContext> observed)
    {
        options.Events.OnAnyEvent = context =>
        {
            observed.Add(context);
            return Task.CompletedTask;
        };
    }

    private static Fixture CreateFixture(params IUserLifecycleIntegration[] integrations)
        => CreateFixtureWithOptions(null, integrations);

    private static Fixture CreateFixtureWithOptions(Action<UAuthServerOptions>? configureOptions, params IUserLifecycleIntegration[] integrations)
    {
        var access = new Mock<IAccessOrchestrator>(MockBehavior.Strict);
        var atomic = new Mock<IUAuthAtomicExecutor>(MockBehavior.Strict);
        var lifecycleFactory = new Mock<IUserLifecycleStoreFactory>(MockBehavior.Strict);
        var identifierFactory = new Mock<IUserIdentifierStoreFactory>(MockBehavior.Strict);
        var profileFactory = new Mock<IUserProfileStoreFactory>(MockBehavior.Strict);
        var lifecycleStore = new Mock<IUserLifecycleStore>(MockBehavior.Strict);
        var identifierStore = new Mock<IUserIdentifierStore>(MockBehavior.Strict);
        var profileStore = new Mock<IUserProfileStore>(MockBehavior.Strict);
        var validator = new Mock<IUserCreateValidator>(MockBehavior.Strict);
        var identifierValidator = new Mock<IUserIdentifierValidator>(MockBehavior.Strict);
        var normalizer = new Mock<IIdentifierNormalizer>(MockBehavior.Strict);
        var identifierAvailability = new Mock<IUserIdentifierAvailabilityService>(MockBehavior.Strict);
        var identifierVerifier = new Mock<IUserIdentifierVerifier>(MockBehavior.Strict);
        var sessionFactory = new Mock<ISessionStoreFactory>(MockBehavior.Strict);
        var queryStoreFactory = new Mock<IUserSummaryQueryStoreFactory>(MockBehavior.Strict);
        var sessionStore = new Mock<ISessionStore>(MockBehavior.Strict);
        var clock = new Mock<IClock>(MockBehavior.Strict);
        var queryStore = new Mock<IUserSummaryQueryStore>(MockBehavior.Strict);
        var userRuntime = new Mock<IUserRuntimeStateProvider>(MockBehavior.Strict);
        var refreshTokenFactory = new Mock<IRefreshTokenStoreFactory>(MockBehavior.Strict);
        var refreshTokenStore = new Mock<IRefreshTokenStore>(MockBehavior.Strict);
        var authenticationSecurityStateFactory = new Mock<IAuthenticationSecurityStateStoreFactory>(MockBehavior.Strict);
        var authenticationSecurityStateStore = new Mock<IAuthenticationSecurityStateStore>(MockBehavior.Strict);

        clock.SetupGet(x => x.UtcNow).Returns(Now);

        queryStoreFactory
            .Setup(x => x.Create(It.IsAny<TenantKey>()))
            .Returns(queryStore.Object);

        lifecycleFactory
            .Setup(x => x.Create(It.IsAny<TenantKey>()))
            .Returns(lifecycleStore.Object);

        identifierFactory
            .Setup(x => x.Create(It.IsAny<TenantKey>()))
            .Returns(identifierStore.Object);

        profileFactory
            .Setup(x => x.Create(It.IsAny<TenantKey>()))
            .Returns(profileStore.Object);

        sessionFactory
            .Setup(x => x.Create(It.IsAny<TenantKey>()))
            .Returns(sessionStore.Object);

        sessionStore
            .Setup(x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<CancellationToken>()))
            .Returns<Func<CancellationToken, Task>, CancellationToken>(
                (operation, ct) => operation(ct));

        refreshTokenFactory
            .Setup(x => x.Create(It.IsAny<TenantKey>()))
            .Returns(refreshTokenStore.Object);

        authenticationSecurityStateFactory
            .Setup(x => x.Create(It.IsAny<TenantKey>()))
            .Returns(authenticationSecurityStateStore.Object);

        refreshTokenStore
            .Setup(x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<CancellationToken>()))
            .Returns<Func<CancellationToken, Task>, CancellationToken>(
                (operation, ct) => operation(ct));

        /*
         * Unit-test the service command body without mocking its contents.
         * Authorization itself belongs to IAccessOrchestrator tests.
         */
        access
            .Setup(x => x.ExecuteAsync(
                It.IsAny<AccessContext>(),
                It.IsAny<AccessCommand>(),
                It.IsAny<CancellationToken>()))
            .Returns<AccessContext, AccessCommand, CancellationToken>(
                (_, command, ct) => command.ExecuteAsync(ct));

        access
            .Setup(x => x.ExecuteAsync(
                It.IsAny<AccessContext>(),
                It.IsAny<AccessCommand<(UserCreateResult, UserKey?)>>(),
                It.IsAny<CancellationToken>()))
            .Returns<AccessContext, AccessCommand<(UserCreateResult, UserKey?)>, CancellationToken>(
                (_, command, ct) => command.ExecuteAsync(ct));


        access
            .Setup(x => x.ExecuteAsync(
                It.IsAny<AccessContext>(),
                It.IsAny<AccessCommand<UserIdentifierInfo?>>(),
                It.IsAny<CancellationToken>()))
            .Returns<AccessContext, AccessCommand<UserIdentifierInfo?>, CancellationToken>(
                (_, command, ct) => command.ExecuteAsync(ct));

        access
            .Setup(x => x.ExecuteAsync(
                It.IsAny<AccessContext>(),
                It.IsAny<AccessCommand<bool>>(),
                It.IsAny<CancellationToken>()))
            .Returns<AccessContext, AccessCommand<bool>, CancellationToken>(
                (_, command, ct) => command.ExecuteAsync(ct));


        access
            .Setup(x => x.ExecuteAsync(
                It.IsAny<AccessContext>(),
                It.IsAny<AccessCommand<(UserStatusChangeResult, UserKey?)>>(),
                It.IsAny<CancellationToken>()))
            .Returns<AccessContext, AccessCommand<(UserStatusChangeResult, UserKey?)>, CancellationToken>(
                (_, command, ct) => command.ExecuteAsync(ct));


        access
            .Setup(x => x.ExecuteAsync(
                It.IsAny<AccessContext>(),
                It.IsAny<AccessCommand<(UserDeleteResult, UserKey?)>>(),
                It.IsAny<CancellationToken>()))
            .Returns<AccessContext, AccessCommand<(UserDeleteResult, UserKey?)>, CancellationToken>(
                (_, command, ct) => command.ExecuteAsync(ct));

        access
            .Setup(x => x.ExecuteAsync(
                It.IsAny<AccessContext>(),
                It.IsAny<AccessCommand<IReadOnlyList<UserSummary>>>(),
                It.IsAny<CancellationToken>()))
            .Returns<AccessContext,
                AccessCommand<IReadOnlyList<UserSummary>>,
                CancellationToken>(
                (_, command, ct) => command.ExecuteAsync(ct));

        access
            .Setup(x => x.ExecuteAsync(
                It.IsAny<AccessContext>(),
                It.IsAny<AccessCommand<PagedResult<UserProfileInfo>>>(),
                It.IsAny<CancellationToken>()))
            .Returns<
                AccessContext,
                AccessCommand<PagedResult<UserProfileInfo>>,
                CancellationToken>(
                (_, command, ct) => command.ExecuteAsync(ct));

        access
            .Setup(x => x.ExecuteAsync(
                It.IsAny<AccessContext>(),
                It.IsAny<AccessCommand<PagedResult<UserIdentifierInfo>>>(),
                It.IsAny<CancellationToken>()))
            .Returns<
                AccessContext,
                AccessCommand<PagedResult<UserIdentifierInfo>>,
                CancellationToken>(
                (_, command, ct) => command.ExecuteAsync(ct));

        atomic
            .Setup(x => x.ExecuteAsync<(UserCreateResult, UserKey?)>(
                It.IsAny<Func<CancellationToken, Task<(UserCreateResult, UserKey?)>>>(),
                It.IsAny<CancellationToken>()))
            .Returns<Func<CancellationToken, Task<(UserCreateResult, UserKey?)>>, CancellationToken>(
                (operation, ct) => operation(ct));

        atomic
            .Setup(x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<CancellationToken>()))
            .Returns<Func<CancellationToken, Task>, CancellationToken>(
                (operation, ct) => operation(ct));

        atomic
            .Setup(x => x.ExecuteAsync<(UserDeleteResult, UserKey?)>(
                It.IsAny<Func<CancellationToken, Task<(UserDeleteResult, UserKey?)>>>(),
                It.IsAny<CancellationToken>()))
            .Returns<Func<CancellationToken, Task<(UserDeleteResult, UserKey?)>>, CancellationToken>(
                (operation, ct) => operation(ct));

        atomic
            .Setup(x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<UAuthAtomicRequirement>(),
                It.IsAny<CancellationToken>()))
            .Returns<
                Func<CancellationToken, Task>,
                UAuthAtomicRequirement,
                CancellationToken>(
                (operation, _, ct) => operation(ct));

        access
            .Setup(x => x.ExecuteAsync(It.IsAny<AccessContext>(), It.IsAny<AccessCommand<UserKey?>>(), It.IsAny<CancellationToken>()))
            .Returns<AccessContext, AccessCommand<UserKey?>, CancellationToken>((_, command, ct) => command.ExecuteAsync(ct));

        atomic
            .Setup(x => x.ExecuteAsync(It.IsAny<Func<CancellationToken, Task<UserKey?>>>(), It.IsAny<CancellationToken>()))
            .Returns<Func<CancellationToken, Task<UserKey?>>, CancellationToken>((operation, ct) => operation(ct));

        atomic
            .Setup(x => x.ExecuteAsync(It.IsAny<Func<CancellationToken, Task<UserKey?>>>(), It.IsAny<UAuthAtomicRequirement>(), It.IsAny<CancellationToken>()))
            .Returns<Func<CancellationToken, Task<UserKey?>>, UAuthAtomicRequirement, CancellationToken>((operation, _, ct) => operation(ct));

        userRuntime
            .Setup(x => x.GetAsync(
                It.IsAny<TenantKey>(),
                It.IsAny<UserKey>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                (TenantKey tenant, UserKey userKey, CancellationToken ct) =>
                    new UserRuntimeRecord
                    {
                        UserKey = userKey,
                        Exists = true,
                        IsDeleted = false,
                        IsActive = true,
                        CanAuthenticate = true,
                        SecurityVersion = 0
                    });

        userRuntime
            .Setup(x => x.TryAcquireAuthenticationFenceAsync(
                It.IsAny<TenantKey>(),
                It.IsAny<UserKey>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);

        var serverOptions = new UAuthServerOptions();
        configureOptions?.Invoke(serverOptions);

        var options = Options.Create(serverOptions);

        var sut = new UserApplicationService(
            access.Object,
            atomic.Object,
            lifecycleFactory.Object,
            identifierFactory.Object,
            profileFactory.Object,
            validator.Object,
            identifierValidator.Object,
            integrations,
            normalizer.Object,
            identifierAvailability.Object,
            sessionFactory.Object,
            identifierVerifier.Object,
            queryStoreFactory.Object,
            userRuntime.Object,
            refreshTokenFactory.Object,
            authenticationSecurityStateFactory.Object,
            options,
            clock.Object,
            UAuthEventDispatcherTests.CreateOptionsDispatcher(serverOptions.Events));

        return new Fixture(
            sut,
            access,
            atomic,
            lifecycleStore,
            identifierStore,
            profileStore,
            validator,
            identifierValidator,
            normalizer,
            identifierVerifier,
            sessionStore,
            queryStoreFactory,
            queryStore,
            userRuntime,
            refreshTokenStore,
            authenticationSecurityStateStore,
            clock);
    }

    private static AccessContext CreateContext(
        UserKey? actorUserKey = null,
        UserKey? targetUserKey = null,
        string action = "test")
    {
        actorUserKey ??= UserKey.New();

        return new AccessContext(
            actorUserKey: actorUserKey,
            actorTenant: TenantKey.Single,
            isAuthenticated: true,
            isSystemActor: false,
            actorChainId: null,
            actorRoles: Array.Empty<AccessActorRole>(),
            resource: "users",
            targetUserKey: targetUserKey ?? actorUserKey,
            resourceTenant: TenantKey.Single,
            action: action,
            applicationProfile: UAuthApplicationProfile.NotSpecified,
            attributes: EmptyAttributes.Instance);
    }

    private static CreateUserRequest CreateUserRequest()
        => new()
        {
            UserName = "alice"
        };

    private static void SetupValidCreate(Fixture f, AccessContext context, CreateUserRequest request)
    {
        f.UserCreateValidator
            .Setup(x => x.ValidateAsync(
                context,
                request,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(UserCreateValidatorResult.Success());

        SetupCreateNormalizers(f, request);
    }

    private static void SetupIdentifierPersistence(Fixture f)
    {
        f.IdentifierStore
            .Setup(x => x.AddAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
    }

    private static UserProfile CreateLifecycleTestProfile(
    AccessContext context,
    ProfileKey profileKey,
    DateTimeOffset? deletedAt = null)
    {
        var profile = UserProfile.Create(
            Guid.NewGuid(),
            context.ResourceTenant,
            context.GetTargetUserKey(),
            profileKey,
            Now.AddDays(-100),
            firstName: "Alice",
            lastName: "Smith",
            displayName: "Alice Smith");

        if (deletedAt.HasValue)
        {
            profile.MarkDeleted(deletedAt.Value);
        }

        return profile;
    }

    private static void SetupProfileLookup(
        Fixture f,
        AccessContext context,
        ProfileKey profileKey,
        UserProfile? profile)
    {
        var key = new UserProfileKey(
            context.ResourceTenant,
            context.GetTargetUserKey(),
            profileKey);

        f.ProfileStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(profile);
    }

    private static void VerifyNoProfileLifecycleWrites(Fixture f)
    {
        f.ProfileStore.Verify(
            x => x.RestoreAsync(
                It.IsAny<UserProfileKey>(),
                It.IsAny<long>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.ProfileStore.Verify(
            x => x.PurgeAsync(
                It.IsAny<UserProfileKey>(),
                It.IsAny<long>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.ProfileStore.Verify(
            x => x.SaveAsync(
                It.IsAny<UserProfile>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    private static void SetupSuccessfulCreatePersistence(Fixture f)
    {
        f.LifecycleStore
            .Setup(x => x.AddAsync(
                It.IsAny<UserLifecycle>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        f.ProfileStore
            .Setup(x => x.AddAsync(
                It.IsAny<UserProfile>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        SetupIdentifierPersistence(f);
    }

    private static void SetupDeleteSelfPersistence(Fixture f, UserKey user, UserLifecycle lifecycle)
    {
        var key = new UserLifecycleKey(lifecycle.Tenant, user);

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(lifecycle);

        f.LifecycleStore
            .Setup(x => x.DeleteAsync(
                key,
                lifecycle.Version,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        f.SessionStore
            .Setup(x => x.RevokeRootCascadeAsync(
                user,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        f.RefreshTokenStore
            .Setup(x => x.RevokeAllForUserAsync(
                user,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
    }

    private static void SetupCreateNormalizers(Fixture f, CreateUserRequest request)
    {
        if (!string.IsNullOrWhiteSpace(request.UserName))
        {
            f.IdentifierNormalizer
                .Setup(x => x.Normalize(
                    UserIdentifierType.Username,
                    request.UserName))
                .Returns(new NormalizedIdentifier(
                    request.UserName,
                    request.UserName,
                    true,
                    null));
        }

        if (!string.IsNullOrWhiteSpace(request.Email))
        {
            f.IdentifierNormalizer
                .Setup(x => x.Normalize(
                    UserIdentifierType.Email,
                    request.Email))
                .Returns(new NormalizedIdentifier(
                    request.Email,
                    request.Email,
                    true,
                    null));
        }

        if (!string.IsNullOrWhiteSpace(request.Phone))
        {
            f.IdentifierNormalizer
                .Setup(x => x.Normalize(
                    UserIdentifierType.Phone,
                    request.Phone))
                .Returns(new NormalizedIdentifier(
                    request.Phone,
                    request.Phone,
                    true,
                    null));
        }
    }

    private static UserIdentifier CreateIdentifier(
        UserKey userKey,
        UserIdentifierType type = UserIdentifierType.Email,
        bool isPrimary = false,
        bool isVerified = false,
        string? value = null,
        string? normalizedValue = null,
        long version = 0)
    {
        value ??= type switch
        {
            UserIdentifierType.Username => "alice",
            UserIdentifierType.Email => "alice@example.com",
            UserIdentifierType.Phone => "+905551112233",
            _ => "custom-value"
        };

        normalizedValue ??= value;

        return UserIdentifier.FromProjection(
            id: Guid.NewGuid(),
            tenant: TenantKey.Single,
            userKey: userKey,
            type: type,
            value: value,
            normalizedValue: normalizedValue,
            isPrimary: isPrimary,
            createdAt: Now.AddDays(-1),
            verifiedAt: isVerified ? Now.AddHours(-1) : null,
            updatedAt: null,
            deletedAt: null,
            version: version);
    }

    private static void SetupDeletePersistence(Fixture f, UserKey user, UserLifecycle lifecycle)
    {
        var key = new UserLifecycleKey(
            lifecycle.Tenant,
            user);

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(lifecycle);

        f.LifecycleStore
            .Setup(x => x.DeleteAsync(
                key,
                lifecycle.Version,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        f.SessionStore
            .Setup(x => x.RevokeRootCascadeAsync(
                user,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        f.RefreshTokenStore
            .Setup(x => x.RevokeAllForUserAsync(
                user,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
    }

    private static UserLifecycle CreateDeletedLifecycle(AccessContext context, DateTimeOffset deletedAt, long version = 1)
    {
        var lifecycle = UserLifecycle.Create(
            context.ResourceTenant,
            context.GetTargetUserKey(),
            deletedAt.AddDays(-10));

        lifecycle.MarkDeleted(deletedAt);
        lifecycle.Version = version;

        return lifecycle;
    }

    private static void SetupPurgePersistence(Fixture f, UserLifecycle lifecycle, DateTimeOffset cutoff)
    {
        var user = lifecycle.UserKey;

        var key = new UserLifecycleKey(
            lifecycle.Tenant,
            user);

        f.LifecycleStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(lifecycle);

        f.RefreshTokenStore
            .Setup(x => x.PurgeByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        f.SessionStore
            .Setup(x => x.PurgeByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        f.AuthenticationSecurityStateStore
            .Setup(x => x.PurgeByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        f.IdentifierStore
            .Setup(x => x.PurgeByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        f.ProfileStore
            .Setup(x => x.PurgeByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        f.LifecycleStore
            .Setup(x => x.PurgeAsync(
                key,
                lifecycle.Version,
                cutoff,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
    }

    private static void VerifyNoPurgeWrites(Fixture f)
    {
        f.RefreshTokenStore.Verify(
            x => x.PurgeByUserAsync(
                It.IsAny<UserKey>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.SessionStore.Verify(
            x => x.PurgeByUserAsync(
                It.IsAny<UserKey>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.AuthenticationSecurityStateStore.Verify(
            x => x.PurgeByUserAsync(
                It.IsAny<UserKey>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.IdentifierStore.Verify(
            x => x.PurgeByUserAsync(
                It.IsAny<UserKey>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.ProfileStore.Verify(
            x => x.PurgeByUserAsync(
                It.IsAny<UserKey>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.LifecycleStore.Verify(
            x => x.PurgeAsync(
                It.IsAny<UserLifecycleKey>(),
                It.IsAny<long>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    private static Fixture CreateIdentifierLifecycleFixture(Action<UAuthServerOptions>? configure = null)
    {
        return CreateFixtureWithOptions(options =>
        {
            var behavior = options.Identifiers.Behavior;

            behavior.AllowUserOverride = true;
            behavior.AllowAdminOverride = true;

            behavior.AllowMultipleUsernames = true;
            behavior.AllowMultipleEmail = true;
            behavior.AllowMultiplePhone = true;

            behavior.RequireEmailVerification = false;
            behavior.RequirePhoneVerification = false;

            behavior.MaxIdentifiersPerUser = 10;
            behavior.MaxIdentifiersPerType.Clear();

            options.Identifiers.Uniqueness.Email =
                UniquenessScope.Tenant;

            options.SoftDelete.MinimumPurgeAge =
                TimeSpan.FromDays(30);

            configure?.Invoke(options);
        });
    }

    private static UserIdentifier CreateLifecycleTestIdentifier(
        AccessContext context,
        UserIdentifierType type = UserIdentifierType.Email,
        string value = "alice@example.com",
        bool isPrimary = false,
        bool isVerified = false,
        DateTimeOffset? deletedAt = null,
        UserKey? owner = null)
    {
        var identifier = UserIdentifier.Create(
            id: null,
            tenant: context.ResourceTenant,
            userKey: owner ?? context.GetTargetUserKey(),
            type: type,
            value: value,
            normalizedValue: value.ToUpperInvariant(),
            now: Now.AddDays(-100),
            isPrimary: isPrimary);

        if (isVerified)
        {
            identifier.MarkVerified(Now.AddDays(-90));
        }

        if (deletedAt.HasValue)
        {
            identifier.MarkDeleted(deletedAt.Value);
        }

        return identifier;
    }

    private static void SetupIdentifierLifecycleLookup(
        Fixture f,
        UserIdentifier identifier)
    {
        f.IdentifierStore
            .Setup(x => x.GetByIdAsync(
                identifier.Id,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(identifier);
    }

    private static void SetupIdentifierRestoreCandidates(
        Fixture f,
        AccessContext context,
        params UserIdentifier[] identifiers)
    {
        f.IdentifierStore
            .Setup(x => x.GetByUserAsync(
                context.GetTargetUserKey(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(identifiers);
    }

    private static void SetupIdentifierRestoreUniqueness(
        Fixture f,
        UserIdentifier identifier,
        bool withinUserExists = false,
        bool tenantExists = false)
    {
        var withinUserQuery = new IdentifierExistenceQuery(
            identifier.Type,
            identifier.NormalizedValue,
            IdentifierExistenceScope.WithinUser,
            UserKey: identifier.UserKey,
            ExcludeIdentifierId: identifier.Id);

        var tenantQuery = new IdentifierExistenceQuery(
            identifier.Type,
            identifier.NormalizedValue,
            IdentifierExistenceScope.TenantAny,
            UserKey: null,
            ExcludeIdentifierId: identifier.Id);

        f.IdentifierStore
            .Setup(x => x.ExistsAsync(
                withinUserQuery,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new UserIdentifierExistenceResult(withinUserExists));

        f.IdentifierStore
            .Setup(x => x.ExistsAsync(
                tenantQuery,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(
                new UserIdentifierExistenceResult(tenantExists));
    }

    private static void VerifyNoIdentifierLifecycleWrites(Fixture f)
    {
        f.IdentifierStore.Verify(
            x => x.RestoreAsync(
                It.IsAny<Guid>(),
                It.IsAny<long>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.IdentifierStore.Verify(
            x => x.PurgeAsync(
                It.IsAny<Guid>(),
                It.IsAny<long>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.IdentifierStore.Verify(
            x => x.SaveAsync(
                It.IsAny<UserIdentifier>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    private sealed record Fixture(
        UserApplicationService Sut,
        Mock<IAccessOrchestrator> Access,
        Mock<IUAuthAtomicExecutor> Atomic,
        Mock<IUserLifecycleStore> LifecycleStore,
        Mock<IUserIdentifierStore> IdentifierStore,
        Mock<IUserProfileStore> ProfileStore,
        Mock<IUserCreateValidator> UserCreateValidator,
        Mock<IUserIdentifierValidator> IdentifierValidator,
        Mock<IIdentifierNormalizer> IdentifierNormalizer,
        Mock<IUserIdentifierVerifier> IdentifierVerifier,
        Mock<ISessionStore> SessionStore,
        Mock<IUserSummaryQueryStoreFactory> QueryStoreFactory,
        Mock<IUserSummaryQueryStore> QueryStore,
        Mock<IUserRuntimeStateProvider> UserRuntime,
        Mock<IRefreshTokenStore> RefreshTokenStore,
        Mock<IAuthenticationSecurityStateStore> AuthenticationSecurityStateStore,
        Mock<IClock> Clock);
}
