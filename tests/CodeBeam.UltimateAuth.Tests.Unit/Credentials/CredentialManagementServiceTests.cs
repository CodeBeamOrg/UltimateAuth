using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Security;
using CodeBeam.UltimateAuth.Credentials;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.Credentials.InMemory;
using CodeBeam.UltimateAuth.Credentials.Options;
using CodeBeam.UltimateAuth.Credentials.Policies;
using CodeBeam.UltimateAuth.Credentials.Reference;
using CodeBeam.UltimateAuth.Credentials.Reference.Internal;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.ConcurrencyLimiting;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.InMemory;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;
using CodeBeam.UltimateAuth.Tests.Unit.Server;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using CodeBeam.UltimateAuth.Users;
using CodeBeam.UltimateAuth.Users.Contracts;
using Microsoft.Extensions.Options;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public sealed class CredentialManagementServiceTests
{
    private static readonly DateTimeOffset Now = new(2026, 9, 21, 12, 0, 0, TimeSpan.Zero);

    // ---------------------------------------------------------
    // GetAll
    // ---------------------------------------------------------

    [Fact]
    public async Task GetAllAsync_ReturnsCredentialsForTargetUser()
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            UAuthActions.Credentials.ListSelf);

        var credential = CreateCredential(
            user,
            f.OldPasswordHash,
            version: 7);

        f.CredentialStore
            .Setup(x => x.GetByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { credential });

        var result = await f.Sut.GetAllAsync(context, ct: TestContext.Current.CancellationToken);

        result.Credentials.Should().ContainSingle();

        var dto = result.Credentials.Single();
        dto.Id.Should().Be(credential.Id);
        dto.Type.Should().Be(CredentialType.Password);
        dto.Status.Should().Be(CredentialSecurityStatus.Active);
        dto.Version.Should().Be(7);
    }

    // ---------------------------------------------------------
    // Add
    // ---------------------------------------------------------

    [Fact]
    public async Task AddAsync_HashesSecretAndPersistsCredentialForTargetUser()
    {
        var observations = new List<IAuthEventContext>();
        var f = CreateFixture(CaptureEvents(observations));
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            UAuthActions.Credentials.AddSelf);

        f.Hasher
            .Setup(x => x.Hash("new-password"))
            .Returns(f.OldPasswordHash);

        PasswordCredential? persisted = null;

        f.CredentialStore
            .Setup(x => x.AddAsync(
                It.IsAny<PasswordCredential>(),
                It.IsAny<CancellationToken>()))
            .Callback<PasswordCredential, CancellationToken>(
                (credential, _) => persisted = credential)
            .Returns(Task.CompletedTask);

        var result = await f.Sut.AddAsync(
            context,
            new AddCredentialRequest
            {
                Secret = "new-password"
            }, ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();

        persisted.Should().NotBeNull();
        persisted!.UserKey.Should().Be(user);
        persisted.Tenant.Should().Be(context.ResourceTenant);
        persisted.SecretHash.Should().Be(f.OldPasswordHash);

        result.Id.Should().Be(persisted.Id);
        result.Type.Should().Be(CredentialType.Password);
        var observation = Assert.IsType<CredentialAddedContext>(Assert.Single(observations));
        Assert.Equal(user, observation.SubjectUserKey);
        Assert.Equal(context.ResourceTenant, observation.Tenant);
        Assert.Equal(CredentialType.Password, observation.CredentialType);
    }

    // ---------------------------------------------------------
    // ChangeSecret
    // ---------------------------------------------------------

    [Fact]
    public async Task ChangeSecretAsync_WhenCredentialDoesNotExist_ThrowsNotFound()
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            UAuthActions.Credentials.ChangeSelf);

        f.CredentialStore
            .Setup(x => x.GetByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(Array.Empty<PasswordCredential>());

        var act = () => f.Sut.ChangeSecretAsync(
            context,
            new ChangeCredentialRequest
            {
                CurrentSecret = "old",
                NewSecret = "new"
            });

        await act.Should()
            .ThrowAsync<UAuthNotFoundException>()
            .WithMessage("*credential_not_found*");
    }

    [Fact]
    public async Task ChangeSecretAsync_Self_WhenCurrentSecretMissing_ThrowsNotFound()
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            UAuthActions.Credentials.ChangeSelf);

        var credential = CreateCredential(user, f.OldPasswordHash);

        f.CredentialStore
            .Setup(x => x.GetByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { credential });

        var act = () => f.Sut.ChangeSecretAsync(
            context,
            new ChangeCredentialRequest
            {
                CurrentSecret = null,
                NewSecret = "new-password"
            });

        await act.Should()
            .ThrowAsync<UAuthValidationException>();

        f.Hasher.Verify(
            x => x.Hash(It.IsAny<string>()),
            Times.Never);
    }

    [Fact]
    public async Task ChangeSecretAsync_Self_WhenCurrentSecretInvalid_ThrowsConflict()
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            UAuthActions.Credentials.ChangeSelf);

        var credential = CreateCredential(user, f.OldPasswordHash);

        f.CredentialStore
            .Setup(x => x.GetByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { credential });

        f.Hasher
            .Setup(x => x.Verify(
                f.OldPasswordHash,
                "wrong-password"))
            .Returns(false);

        var act = () => f.Sut.ChangeSecretAsync(
            context,
            new ChangeCredentialRequest
            {
                CurrentSecret = "wrong-password",
                NewSecret = "new-password"
            });

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should().Be("invalid_credentials");
    }

    [Fact]
    public async Task ChangeSecretAsync_WhenNewSecretMatchesCurrent_ThrowsValidation()
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            UAuthActions.Credentials.ChangeSelf);

        var credential = CreateCredential(user, f.OldPasswordHash);

        f.CredentialStore
            .Setup(x => x.GetByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { credential });

        f.Hasher
            .Setup(x => x.Verify(
                f.OldPasswordHash,
                "current-password"))
            .Returns(true);

        f.Hasher
            .Setup(x => x.Verify(
                f.OldPasswordHash,
                "same-password"))
            .Returns(true);

        f.PasswordPipeline
            .Setup(x => x.ValidateAsync(
                It.Is<PasswordValidationRequest>(r =>
                    r.Context.Password == "same-password" &&
                    r.ExistingCredentialKey.HasValue),
                It.IsAny<EffectivePasswordPolicyOptions>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(PasswordPolicyResult.Failure(
                new PasswordPolicyViolation(
                    PasswordPolicyErrorCodes.ReusedPassword,
                    "Password was previously used.")));

        var act = () => f.Sut.ChangeSecretAsync(
            context,
            new ChangeCredentialRequest
            {
                CurrentSecret = "current-password",
                NewSecret = "same-password"
            });

        var exception = await act.Should()
            .ThrowAsync<UAuthValidationException>();

        exception.Which.Code.Should().Be(PasswordPolicyErrorCodes.ReusedPassword);

        f.CredentialStore.Verify(
            x => x.SaveAsync(
                It.IsAny<PasswordCredential>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ChangeSecretAsync_Self_ObservesOnlyAfterRequiredInvalidation(bool invalidationFails)
    {
        var observations = new List<IAuthEventContext>();
        var f = CreateFixture(CaptureEvents(observations));
        var user = UserKey.New();
        var chainId = SessionChainId.New();

        var context = TestAccessContext.ForUser(
            user,
            UAuthActions.Credentials.ChangeSelf,
            actorChainId: chainId);

        var credential = CreateCredential(
            user,
            f.OldPasswordHash,
            version: 12);

        f.CredentialStore
            .Setup(x => x.GetByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { credential });

        f.Hasher
            .Setup(x => x.Verify(
                f.OldPasswordHash,
                "current-password"))
            .Returns(true);

        f.Hasher
            .Setup(x => x.Verify(
                f.OldPasswordHash,
                "new-password"))
            .Returns(false);

        f.Hasher
            .Setup(x => x.Hash("new-password"))
            .Returns(f.NewPasswordHash);

        f.CredentialStore
            .Setup(x => x.SaveAsync(
                It.Is<PasswordCredential>(c =>
                    c.UserKey == user &&
                    c.SecretHash == f.NewPasswordHash),
                12,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        f.SessionStore
            .Setup(x => x.RevokeOtherChainsAsync(
                user,
                chainId,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(() =>
            {
                Assert.Empty(observations);
                return invalidationFails
                    ? Task.FromException(new InvalidOperationException("session write failed"))
                    : Task.CompletedTask;
            });

        var operation = () => f.Sut.ChangeSecretAsync(
            context,
            new ChangeCredentialRequest
            {
                CurrentSecret = "current-password",
                NewSecret = "new-password"
            }, ct: TestContext.Current.CancellationToken);

        if (invalidationFails)
        {
            await Assert.ThrowsAsync<InvalidOperationException>(operation);
            Assert.Empty(observations);
        }
        else
        {
            Assert.True((await operation()).IsSuccess);
            Assert.Equal(user, Assert.IsType<PasswordChangedContext>(Assert.Single(observations)).SubjectUserKey);
        }

        f.SessionStore.Verify(x => x.RevokeOtherChainsAsync(
            user,
            chainId,
            Now,
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.SessionStore.Verify(x => x.RevokeAllChainsAsync(
            It.IsAny<UserKey>(),
            It.IsAny<DateTimeOffset>(),
            It.IsAny<CancellationToken>()),
            Times.Never);

        f.CredentialSessionPolicy.Verify(x => x.Resolve(CredentialChangeReason.SelfChange), Times.Once);
    }

    [Fact]
    public async Task ChangeSecretAsync_SelfWithoutActorChain_RevokesAllChains()
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            UAuthActions.Credentials.ChangeSelf,
            actorChainId: null);

        SetupSuccessfulChange(f, user);

        f.SessionStore
            .Setup(x => x.RevokeAllChainsAsync(
                user,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var result = await f.Sut.ChangeSecretAsync(
            context,
            new ChangeCredentialRequest
            {
                CurrentSecret = "current-password",
                NewSecret = "new-password"
            }, ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();

        f.SessionStore.Verify(x => x.RevokeAllChainsAsync(
            user,
            Now,
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.CredentialSessionPolicy.Verify(x => x.Resolve(CredentialChangeReason.SelfChange), Times.Once);

        f.RefreshTokenStoreFactory.Verify(
            x => x.Create(context.ResourceTenant),
            Times.Once);

        f.RefreshTokenStore.Verify(
            x => x.RevokeAllForUserAsync(
                user,
                Now,
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task ChangeSecretAsync_Admin_WhenValid_DoesNotRequireCurrentSecret_AndRevokesAllChains()
    {
        var f = CreateFixture();

        var actor = UserKey.New();
        var target = UserKey.New();

        var context = TestAccessContext.ForTargetUser(
            actor,
            target,
            UAuthActions.Credentials.ChangeAdmin);

        var credential = CreateCredential(
            target,
            f.OldPasswordHash,
            version: 4);

        f.CredentialStore
            .Setup(x => x.GetByUserAsync(
                target,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { credential });

        f.Hasher
            .Setup(x => x.Verify(
                f.OldPasswordHash,
                "new-password"))
            .Returns(false);

        f.Hasher
            .Setup(x => x.Hash("new-password"))
            .Returns(f.NewPasswordHash);

        f.CredentialStore
            .Setup(x => x.SaveAsync(
                It.Is<PasswordCredential>(c =>
                    c.SecretHash == f.NewPasswordHash),
                4,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        f.SessionStore
            .Setup(x => x.RevokeAllChainsAsync(
                target,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var result = await f.Sut.ChangeSecretAsync(
            context,
            new ChangeCredentialRequest
            {
                CurrentSecret = null,
                NewSecret = "new-password"
            }, ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();

        f.Hasher.Verify(x => x.Verify(
            f.OldPasswordHash,
            It.IsAny<string>()),
            Times.Never);

        f.SessionStore.Verify(x => x.RevokeAllChainsAsync(
            target,
            Now,
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.CredentialSessionPolicy.Verify(x => x.Resolve(CredentialChangeReason.AdminChange), Times.Once);

        f.SessionStore.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.PasswordPipeline.Verify(
            x => x.ValidateAsync(
                It.Is<PasswordValidationRequest>(r =>
                    r.ExistingCredentialKey.HasValue),
                It.IsAny<EffectivePasswordPolicyOptions>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.RefreshTokenStoreFactory.Verify(
            x => x.Create(context.ResourceTenant),
            Times.Once);

        f.RefreshTokenStore.Verify(
            x => x.RevokeAllForUserAsync(
                target,
                Now,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.RefreshTokenStore.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    // ---------------------------------------------------------
    // Revoke
    // ---------------------------------------------------------

    [Fact]
    public async Task RevokeAsync_WhenCredentialBelongsToDifferentUser_ReturnsNotFound()
    {
        var f = CreateFixture();

        var target = UserKey.New();
        var other = UserKey.New();
        var id = Guid.NewGuid();

        var context = TestAccessContext.ForUser(
            target,
            UAuthActions.Credentials.RevokeSelf);

        var credential = CreateCredential(
            other,
            f.OldPasswordHash,
            id: id);

        f.CredentialStore
            .Setup(x => x.GetAsync(
                new CredentialKey(context.ResourceTenant, id),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(credential);

        var result = await f.Sut.RevokeAsync(
            context,
            new RevokeCredentialRequest
            {
                Id = id
            }, ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeFalse();
        result.Error.Should().Be("credential_not_found");

        f.CredentialStore.Verify(x => x.SaveAsync(
            It.IsAny<PasswordCredential>(),
            It.IsAny<long>(),
            It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task RevokeAsync_WhenValid_RevokesUsingStoreWithExpectedVersion()
    {
        var f = CreateFixture();
        var user = UserKey.New();
        var id = Guid.NewGuid();
        var ct = TestContext.Current.CancellationToken;

        var context = TestAccessContext.ForUser(
            user,
            UAuthActions.Credentials.RevokeSelf);

        var credential = CreateCredential(
            user,
            f.OldPasswordHash,
            id: id,
            version: 9);

        var key = new CredentialKey(
            context.ResourceTenant,
            id);

        f.CredentialStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(credential);

        f.CredentialStore
            .Setup(x => x.RevokeAsync(
                key,
                9,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var result = await f.Sut.RevokeAsync(
            context,
            new RevokeCredentialRequest
            {
                Id = id
            },
            ct);

        result.IsSuccess.Should().BeTrue();
        result.Error.Should().BeNull();

        f.CredentialStore.Verify(
            x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.CredentialStore.Verify(
            x => x.RevokeAsync(
                key,
                9,
                Now,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.CredentialStore.Verify(
            x => x.SaveAsync(
                It.IsAny<PasswordCredential>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.AtomicExecutor.Verify(
            x => x.ExecuteAsync<CredentialActionResult>(
                It.IsAny<Func<CancellationToken, Task<CredentialActionResult>>>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        credential.IsRevoked.Should().BeFalse();
        credential.Security.RevokedAt.Should().BeNull();
        credential.Version.Should().Be(9);
    }

    // ---------------------------------------------------------
    // Delete
    // ---------------------------------------------------------

    [Fact]
    public async Task DeleteAsync_WhenValid_SoftDeletesCredential()
    {
        var f = CreateFixture();

        var actor = UserKey.New();
        var target = UserKey.New();
        var id = Guid.NewGuid();

        var context = TestAccessContext.ForTargetUser(
            actorUserKey: actor,
            targetUserKey: target,
            action: UAuthActions.Credentials.DeleteAdmin);

        var credential = CreateCredential(
            target,
            f.OldPasswordHash,
            id: id,
            version: 5);

        var key = new CredentialKey(
            context.ResourceTenant,
            id);

        f.CredentialStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(credential);

        f.CredentialStore
            .Setup(x => x.DeleteAsync(
                key,
                5,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var result = await f.Sut.DeleteAsync(
            context,
            new DeleteCredentialRequest
            {
                Id = id
            },
            ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue(
            $"delete should succeed but returned '{result.Error}'");

        result.Error.Should().BeNull();
        f.Clock.VerifyGet(x => x.UtcNow, Times.Once);

        f.CredentialStore.Verify(
            x => x.DeleteAsync(
                key,
                5,
                Now,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.CredentialStore.Verify(
            x => x.PurgeAsync(
                It.IsAny<CredentialKey>(),
                It.IsAny<long>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task DeleteAsync_WhenCredentialBelongsToDifferentUser_ReturnsNotFound()
    {
        var f = CreateFixture();

        var target = UserKey.New();
        var other = UserKey.New();
        var id = Guid.NewGuid();

        var actor = UserKey.New();

        var context = TestAccessContext.ForTargetUser(
            actor,
            target,
            UAuthActions.Credentials.DeleteAdmin);

        f.CredentialStore
            .Setup(x => x.GetAsync(
                new CredentialKey(context.ResourceTenant, id),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(CreateCredential(
                other,
                f.OldPasswordHash,
                id: id));

        var result = await f.Sut.DeleteAsync(
            context,
            new DeleteCredentialRequest
            {
                Id = id,
            }, ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeFalse();
        result.Error.Should().Be("credential_not_found");

        f.CredentialStore.Verify(x => x.DeleteAsync(
            It.IsAny<CredentialKey>(),
            It.IsAny<long>(),
            It.IsAny<DateTimeOffset>(),
            It.IsAny<CancellationToken>()),
            Times.Never);
    }


    // ---------------------------------------------------------
    // BeginReset / CompleteReset - Target Authorization
    // ---------------------------------------------------------

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task BeginResetAsync_Admin_WhenIdentifierDoesNotMatchTarget_RejectsWithoutMutation(
        bool identifierExists)
    {
        var f = CreateFixture();
        var actor = UserKey.New();
        var target = UserKey.New();
        var other = UserKey.New();
        const string identifier = "other@example.com";

        var context = TestAccessContext.ForTargetUser(
            actor,
            target,
            UAuthActions.Credentials.BeginResetAdmin);

        f.IdentifierResolver
            .Setup(x => x.ResolveAsync(
                context.ResourceTenant,
                identifier,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(identifierExists
                ? CreateResolution(context, identifier, other)
                : null);

        var act = () => f.Sut.BeginResetAsync(
            context,
            new BeginResetCredentialRequest
            {
                Identifier = identifier,
                CredentialType = CredentialType.Password,
                ResetCodeType = ResetCodeType.Token
            });

        var exception = await act.Should()
            .ThrowAsync<UAuthValidationException>();

        exception.Which.Code.Should()
            .Be("credential_target_mismatch");

        f.SecurityManager.Verify(
            x => x.GetOrCreateFactorAsync(
                It.IsAny<TenantKey>(),
                It.IsAny<UserKey>(),
                It.IsAny<CredentialType>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.TokenGenerator.Verify(
            x => x.Generate(),
            Times.Never);

        f.ResetNotifier.Verify(
            x => x.NotifyAsync(
                It.IsAny<CredentialResetNotification>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CompleteResetAsync_Admin_WhenIdentifierDoesNotMatchTarget_RejectsWithoutMutation(
        bool identifierExists)
    {
        var f = CreateFixture();
        var actor = UserKey.New();
        var target = UserKey.New();
        var other = UserKey.New();
        const string identifier = "other@example.com";

        var context = TestAccessContext.ForTargetUser(
            actor,
            target,
            UAuthActions.Credentials.CompleteResetAdmin);

        f.IdentifierResolver
            .Setup(x => x.ResolveAsync(
                context.ResourceTenant,
                identifier,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(identifierExists
                ? CreateResolution(context, identifier, other)
                : null);

        var act = () => f.Sut.CompleteResetAsync(
            context,
            new CompleteResetCredentialRequest
            {
                Identifier = identifier,
                CredentialType = CredentialType.Password,
                ResetToken = "valid-token",
                NewSecret = "new-password"
            });

        var exception = await act.Should()
            .ThrowAsync<UAuthValidationException>();

        exception.Which.Code.Should()
            .Be("credential_target_mismatch");

        f.SecurityManager.Verify(
            x => x.GetOrCreateFactorAsync(
                It.IsAny<TenantKey>(),
                It.IsAny<UserKey>(),
                It.IsAny<CredentialType>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.CredentialStore.Verify(
            x => x.SaveAsync(
                It.IsAny<PasswordCredential>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task BeginResetAsync_Anonymous_UnknownIdentifier_DoesNotRequireTarget()
    {
        var f = CreateFixture();
        const string identifier = "unknown@example.com";

        var context = TestAccessContext.WithAction(
            UAuthActions.Credentials.BeginResetAnonymous);

        f.IdentifierResolver
            .Setup(x => x.ResolveAsync(
                context.ResourceTenant,
                identifier,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((LoginIdentifierResolution?)null);

        var result = await f.Sut.BeginResetAsync(
            context,
            new BeginResetCredentialRequest
            {
                Identifier = identifier,
                CredentialType = CredentialType.Password,
                ResetCodeType = ResetCodeType.Token
            }, ct: TestContext.Current.CancellationToken);

        result.ExpiresAt.Should().BeAfter(Now);

        f.SecurityManager.Verify(
            x => x.GetOrCreateFactorAsync(
                It.IsAny<TenantKey>(),
                It.IsAny<UserKey>(),
                It.IsAny<CredentialType>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.ResetNotifier.Verify(
            x => x.NotifyAsync(
                It.IsAny<CredentialResetNotification>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task CompleteResetAsync_Anonymous_UnknownIdentifier_ReturnsGenericFailureWithoutRequiringTarget()
    {
        var f = CreateFixture();
        const string identifier = "unknown@example.com";

        var context = TestAccessContext.WithAction(
            UAuthActions.Credentials.CompleteResetAnonymous);

        f.IdentifierResolver
            .Setup(x => x.ResolveAsync(
                context.ResourceTenant,
                identifier,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((LoginIdentifierResolution?)null);

        var exception = await Assert.ThrowsAsync<UAuthValidationException>(
            () => f.Sut.CompleteResetAsync(
                context,
                new CompleteResetCredentialRequest
                {
                    Identifier = identifier,
                    CredentialType = CredentialType.Password,
                    ResetToken = "some-token",
                    NewSecret = "new-password"
                },
                ct: TestContext.Current.CancellationToken));

        exception.Code.Should().Be("invalid_reset_proof");

        f.IdentifierResolver.Verify(
            x => x.ResolveAsync(
                context.ResourceTenant,
                identifier,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.SecurityManager.Verify(
            x => x.GetOrCreateFactorAsync(
                It.IsAny<TenantKey>(),
                It.IsAny<UserKey>(),
                It.IsAny<CredentialType>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task AddAsync_WhenPasswordPolicyRejects_DoesNotHashOrPersist()
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            UAuthActions.Credentials.AddSelf);

        f.PasswordPipeline
            .Setup(x => x.ValidateAsync(
                It.Is<PasswordValidationRequest>(r =>
                    r.Context.Password == "weak"),
                It.IsAny<EffectivePasswordPolicyOptions>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(PasswordPolicyResult.Failure(
                new PasswordPolicyViolation(
                    PasswordPolicyErrorCodes.TooShort,
                    "Password is too short.")));

        var act = () => f.Sut.AddAsync(
            context,
            new AddCredentialRequest
            {
                Secret = "weak"
            });

        var exception = await act.Should()
            .ThrowAsync<UAuthValidationException>();

        exception.Which.Code.Should()
            .Be(PasswordPolicyErrorCodes.TooShort);

        f.Hasher.Verify(
            x => x.Hash(It.IsAny<string>()),
            Times.Never);

        f.CredentialStore.Verify(
            x => x.AddAsync(
                It.IsAny<PasswordCredential>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task ChangeSecretAsync_WhenPolicyRejects_DoesNotSaveOrRevokeSessions()
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            UAuthActions.Credentials.ChangeSelf);

        var credential = CreateCredential(
            user,
            f.OldPasswordHash);

        f.CredentialStore
            .Setup(x => x.GetByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { credential });

        f.Hasher
            .Setup(x => x.Verify(
                f.OldPasswordHash,
                "current-password"))
            .Returns(true);

        f.PasswordPipeline
            .Setup(x => x.ValidateAsync(
                It.Is<PasswordValidationRequest>(r =>
                    r.Context.Password == "weak"),
                It.IsAny<EffectivePasswordPolicyOptions>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(PasswordPolicyResult.Failure(
                new PasswordPolicyViolation(
                    PasswordPolicyErrorCodes.TooShort,
                    "Password is too short.")));

        var act = () => f.Sut.ChangeSecretAsync(
            context,
            new ChangeCredentialRequest
            {
                CurrentSecret = "current-password",
                NewSecret = "weak"
            });

        await act.Should()
            .ThrowAsync<UAuthValidationException>();

        f.CredentialStore.Verify(
            x => x.SaveAsync(
                It.IsAny<PasswordCredential>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.SessionStore.Verify(
            x => x.RevokeAllChainsAsync(
                It.IsAny<UserKey>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.SessionStore.Verify(
            x => x.RevokeOtherChainsAsync(
                It.IsAny<UserKey>(),
                It.IsAny<SessionChainId>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task AddAsync_UsesEffectivePasswordPolicyOptions()
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            UAuthActions.Credentials.AddSelf);

        f.EffectiveOptionsProvider
            .Setup(x => x.GetEffective(
                context.ResourceTenant,
                UAuthApplicationProfile.NotSpecified))
            .Returns(new EffectiveUAuthServerOptions
            {
                Mode = UAuthMode.PureOpaque,
                Options = new UAuthServerOptions
                {
                    Password = new PasswordPolicyOptions
                    {
                        Level = PasswordPolicyLevel.Strict
                    }
                }
            });

        f.Hasher
            .Setup(x => x.Hash("ValidPassword123!"))
            .Returns(f.NewPasswordHash);

        f.CredentialStore
            .Setup(x => x.AddAsync(
                It.IsAny<PasswordCredential>(),
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        await f.Sut.AddAsync(
            context,
            new AddCredentialRequest
            {
                Secret = "ValidPassword123!"
            }, ct: TestContext.Current.CancellationToken);

        f.PasswordPipeline.Verify(
            x => x.ValidateAsync(
                It.Is<PasswordValidationRequest>(r =>
                    r.Context.Password == "ValidPassword123!"),
                It.Is<EffectivePasswordPolicyOptions>(o =>
                    o.Level == PasswordPolicyLevel.Strict &&
                    o.MinLength == 15),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }


    [Fact]
    public async Task DeleteInternalAsync_SoftDeletesUserCredentialsWithinAtomicExecution()
    {
        var f = CreateFixture();
        var tenant = TenantKey.Single;
        var user = UserKey.New();
        var ct = TestContext.Current.CancellationToken;

        var credential = CreateCredential(
            user,
            f.OldPasswordHash,
            version: 5);

        var key = new CredentialKey(tenant, credential.Id);

        var atomicExecutionCalled = false;
        var insideAtomicExecution = false;

        f.AtomicExecutor
            .Setup(x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<CancellationToken>()))
            .Returns<Func<CancellationToken, Task>, CancellationToken>(
                async (action, innerCt) =>
                {
                    atomicExecutionCalled = true;
                    insideAtomicExecution = true;

                    try
                    {
                        await action(innerCt);
                    }
                    finally
                    {
                        insideAtomicExecution = false;
                    }
                });

        f.CredentialStore
            .Setup(x => x.GetByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .Callback(() =>
                insideAtomicExecution.Should().BeTrue())
            .ReturnsAsync(new[] { credential });

        f.CredentialStore
            .Setup(x => x.DeleteAsync(
                key,
                credential.Version,
                Now,
                It.IsAny<CancellationToken>()))
            .Callback(() =>
                insideAtomicExecution.Should().BeTrue())
            .Returns(Task.CompletedTask);

        var service = (IUserCredentialsInternalService)f.Sut;

        var result = await service.DeleteInternalAsync(
            tenant,
            user,
            ct);

        result.IsSuccess.Should().BeTrue();
        atomicExecutionCalled.Should().BeTrue();
        insideAtomicExecution.Should().BeFalse();

        f.AtomicExecutor.Verify(
            x => x.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(),
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.CredentialStoreFactory.Verify(
            x => x.Create(tenant),
            Times.Once);

        f.CredentialStore.Verify(
            x => x.GetByUserAsync(
                user,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.CredentialStore.Verify(
            x => x.DeleteAsync(
                key,
                5,
                Now,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.CredentialStore.VerifyNoOtherCalls();
        f.HistoryStoreFactory.VerifyNoOtherCalls();
        f.AccessOrchestrator.VerifyNoOtherCalls();
    }


    [Fact]
    public async Task CompleteResetAsync_ValidRecovery_UnlocksPasswordFactor()
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForTargetUser(
            UserKey.New(),
            user,
            UAuthActions.Credentials.CompleteResetAdmin);

        const string identifier = "locked@example.com";
        const string token = "valid-reset-token";
        const string tokenHash = "hashed-reset-token";

        var credential = CreateCredential(
            user, f.OldPasswordHash, version: 3);

        var locked = AuthenticationSecurityState
            .CreateFactor(
                context.ResourceTenant,
                user,
                CredentialType.Password)
            .RegisterFailure(
                Now, 1,
                TimeSpan.FromMinutes(15),
                TimeSpan.FromMinutes(15))
            .BeginReset(
                tokenHash, Now.AddMinutes(-1),
                TimeSpan.FromMinutes(10));

        f.IdentifierResolver.Setup(x => x.ResolveAsync(
                context.ResourceTenant,
                identifier,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(CreateResolution(context, identifier, user));

        f.SecurityManager.Setup(x => x.GetOrCreateFactorAsync(
                context.ResourceTenant,
                user,
                CredentialType.Password,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(locked);

        f.TokenHasher.Setup(x => x.Verify(tokenHash, token))
            .Returns(true);

        f.CredentialStore.Setup(x => x.GetByUserAsync(
                user, It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { credential });

        f.CredentialStore.Setup(x => x.GetAsync(
                new CredentialKey(context.ResourceTenant, credential.Id),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(credential);

        f.Hasher.Setup(x => x.Hash("new-password"))
            .Returns(f.NewPasswordHash);

        f.CredentialStore.Setup(x => x.SaveAsync(
                It.Is<PasswordCredential>(
                    c => c.SecretHash == f.NewPasswordHash),
                3,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        AuthenticationSecurityState? persistedState = null;

        f.SecurityManager.Setup(x => x.UpdateAsync(
                It.IsAny<AuthenticationSecurityState>(),
                locked.SecurityVersion,
                It.IsAny<CancellationToken>()))
            .Callback<AuthenticationSecurityState, long, CancellationToken>(
                (state, _, _) => persistedState = state)
            .Returns(Task.CompletedTask);

        f.SessionStore.Setup(x => x.RevokeAllChainsAsync(
                user, Now, It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var result = await f.Sut.CompleteResetAsync(
            context,
            new CompleteResetCredentialRequest
            {
                Identifier = identifier,
                CredentialType = CredentialType.Password,
                ResetToken = token,
                NewSecret = "new-password"
            },
            TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();

        persistedState.Should().NotBeNull();
        persistedState!.IsLocked(Now).Should().BeFalse();
        persistedState.FailedAttempts.Should().Be(0);
        persistedState.LastFailedAt.Should().BeNull();
        persistedState.LockedUntil.Should().BeNull();
        persistedState.ResetConsumedAt.Should().Be(Now);
        persistedState.ResetTokenHash.Should().BeNull();

        persistedState.SecurityVersion.Should()
            .Be(locked.SecurityVersion + 2);

        f.CredentialSessionPolicy.Verify(
            x => x.Resolve(CredentialChangeReason.Recovery),
            Times.Once);
    }

    [Fact]
    public async Task CompleteResetAsync_InvalidToken_DoesNotUnlockFactor()
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForTargetUser(
            UserKey.New(),
            user,
            UAuthActions.Credentials.CompleteResetAdmin);

        const string identifier = "locked@example.com";
        const string tokenHash = "hashed-reset-token";

        var locked = AuthenticationSecurityState
            .CreateFactor(
                context.ResourceTenant,
                user,
                CredentialType.Password)
            .RegisterFailure(
                Now, 1,
                TimeSpan.FromMinutes(15),
                TimeSpan.FromMinutes(15))
            .BeginReset(
                tokenHash, Now.AddMinutes(-1),
                TimeSpan.FromMinutes(10));

        f.IdentifierResolver.Setup(x => x.ResolveAsync(
                context.ResourceTenant,
                identifier,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(CreateResolution(context, identifier, user));

        f.SecurityManager.Setup(x => x.GetOrCreateFactorAsync(
                context.ResourceTenant,
                user,
                CredentialType.Password,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(locked);

        f.TokenHasher.Setup(x => x.Verify(
                tokenHash, "invalid-token"))
            .Returns(false);

        f.SecurityManager.Setup(x => x.UpdateAsync(
                It.IsAny<AuthenticationSecurityState>(),
                locked.SecurityVersion,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var act = () => f.Sut.CompleteResetAsync(
            context,
            new CompleteResetCredentialRequest
            {
                Identifier = identifier,
                CredentialType = CredentialType.Password,
                ResetToken = "invalid-token",
                NewSecret = "new-password"
            });

        await act.Should().ThrowAsync<UAuthConflictException>();

        f.SecurityManager.Verify(x => x.UpdateAsync(
            It.Is<AuthenticationSecurityState>(
                s => s.LockedUntil == locked.LockedUntil &&
                     s.FailedAttempts == locked.FailedAttempts),
            locked.SecurityVersion,
            It.IsAny<CancellationToken>()), Times.Once);

        f.CredentialStore.Verify(x => x.SaveAsync(
            It.IsAny<PasswordCredential>(),
            It.IsAny<long>(),
            It.IsAny<CancellationToken>()), Times.Never);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RestoreAsync_WhenValid_RestoresCredentialWithoutChangingSecurityState(bool revoked)
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            "credentials.restore.admin");

        var credential = CreateDeletedCredential(
            f, user, version: 7);

        if (revoked)
        {
            credential.Revoke(Now.AddDays(-3));
        }

        var original = credential.Snapshot();

        var key = SetupLifecycleCredentialLookup(
            f, context, credential);

        f.CredentialStore
            .Setup(x => x.GetByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(Array.Empty<PasswordCredential>());

        f.CredentialStore
            .Setup(x => x.RestoreAsync(
                key,
                7,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var ct = TestContext.Current.CancellationToken;

        var result = await f.Sut.RestoreAsync(
            context, credential.Id, ct);

        result.IsSuccess.Should().BeTrue();
        result.Error.Should().BeNull();

        f.CredentialStore.Verify(
            x => x.GetAsync(key, ct),
            Times.Once);

        f.CredentialStore.Verify(
            x => x.GetByUserAsync(user, ct),
            Times.Once);

        f.CredentialStore.Verify(
            x => x.RestoreAsync(key, 7, Now, ct),
            Times.Once);

        f.AtomicExecutor.Verify(
            x => x.ExecuteAsync<CredentialActionResult>(
                It.IsAny<Func<CancellationToken, Task<CredentialActionResult>>>(),
                UAuthAtomicRequirement.Serializable,
                ct),
            Times.Once);

        f.UserRuntime.Verify(
            x => x.TryAcquireAuthenticationFenceAsync(
                context.ResourceTenant,
                user,
                0,
                ct),
            Times.Once);

        credential.Should().BeEquivalentTo(original);
        credential.IsRevoked.Should().Be(revoked);

        f.CredentialStore.VerifyNoOtherCalls();
        f.Hasher.VerifyNoOtherCalls();
        f.HistoryStore.VerifyNoOtherCalls();
        f.SecurityManager.VerifyNoOtherCalls();
        f.SessionStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task LifecycleOperation_WhenCredentialMissingOrForeign_ReturnsNotFound(bool purge, bool foreignOwner)
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            purge
                ? "credentials.purge.admin"
                : "credentials.restore.admin");

        var credential = CreateDeletedCredential(
            f,
            UserKey.New(),
            deletedAt: Now.AddDays(-40));

        var key = new CredentialKey(
            context.ResourceTenant,
            credential.Id);

        f.CredentialStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(foreignOwner ? credential : null);

        var ct = TestContext.Current.CancellationToken;

        var result = purge
            ? await f.Sut.PurgeAsync(
                context, credential.Id, ct)
            : await f.Sut.RestoreAsync(
                context, credential.Id, ct);

        result.IsSuccess.Should().BeFalse();
        result.Error.Should().Be("credential_not_found");

        f.CredentialStore.Verify(
            x => x.GetAsync(key, ct),
            Times.Once);

        f.CredentialStore.VerifyNoOtherCalls();

        f.HistoryStore.VerifyNoOtherCalls();
        f.SessionStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task LifecycleOperation_WhenCredentialIsNotDeleted_ThrowsConflict(bool purge, bool revoked)
    {
        var f = CreateFixture();

        f.ServerOptions.SoftDelete.MinimumPurgeAge =
            TimeSpan.Zero;

        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            purge
                ? "credentials.purge.admin"
                : "credentials.restore.admin");

        var credential = CreateCredential(
            user,
            f.OldPasswordHash,
            version: 4);

        if (revoked)
        {
            credential.Revoke(Now.AddDays(-1));
        }

        var key = SetupLifecycleCredentialLookup(
            f, context, credential);

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeAsync(context, credential.Id, ct)
            : f.Sut.RestoreAsync(context, credential.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should().Be("entity_not_deleted");

        f.CredentialStore.Verify(
            x => x.GetAsync(key, ct),
            Times.Once);

        f.CredentialStore.VerifyNoOtherCalls();

        credential.IsDeleted.Should().BeFalse();
        credential.IsRevoked.Should().Be(revoked);
        credential.Version.Should().Be(4);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RestoreAsync_WhenAnotherNonDeletedPasswordExists_ReturnsConflict(bool existingRevoked)
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            "credentials.restore.admin");

        var deleted = CreateDeletedCredential(
            f, user, version: 5);

        var existing = CreateCredential(
            user,
            f.NewPasswordHash,
            version: 3);

        if (existingRevoked)
        {
            existing.Revoke(Now.AddDays(-1));
        }

        var originalDeleted = deleted.Snapshot();
        var originalExisting = existing.Snapshot();

        var key = SetupLifecycleCredentialLookup(
            f, context, deleted);

        f.CredentialStore
            .Setup(x => x.GetByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { existing });

        var ct = TestContext.Current.CancellationToken;

        var result = await f.Sut.RestoreAsync(
            context, deleted.Id, ct);

        result.IsSuccess.Should().BeFalse();

        result.Error.Should()
            .Be("password_credential_exists");

        f.CredentialStore.Verify(
            x => x.GetAsync(key, ct),
            Times.Once);

        f.CredentialStore.Verify(
            x => x.GetByUserAsync(user, ct),
            Times.Once);

        f.CredentialStore.VerifyNoOtherCalls();

        deleted.Should().BeEquivalentTo(originalDeleted);
        existing.Should().BeEquivalentTo(originalExisting);

        f.Hasher.VerifyNoOtherCalls();
        f.SessionStore.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RestoreAsync_WhenOtherCredentialsAreDeleted_AllowsRestore()
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            "credentials.restore.admin");

        var target = CreateDeletedCredential(
            f, user, version: 5);

        var other = CreateDeletedCredential(
            f,
            user,
            deletedAt: Now.AddDays(-8),
            version: 2);

        var key = SetupLifecycleCredentialLookup(
            f, context, target);

        f.CredentialStore
            .Setup(x => x.GetByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { target, other });

        f.CredentialStore
            .Setup(x => x.RestoreAsync(
                key,
                5,
                Now,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var ct = TestContext.Current.CancellationToken;

        var result = await f.Sut.RestoreAsync(
            context, target.Id, ct);

        result.IsSuccess.Should().BeTrue();
        result.Error.Should().BeNull();

        f.CredentialStore.Verify(
            x => x.RestoreAsync(key, 5, Now, ct),
            Times.Once);

        other.IsDeleted.Should().BeTrue();
        other.Version.Should().Be(2);
    }

    [Theory]
    [InlineData(false, 0)]
    [InlineData(true, 0)]
    [InlineData(false, 30)]
    [InlineData(true, 30)]
    public async Task PurgeAsync_WhenRetentionBoundaryReached_PurgesCredential(bool revoked, int minimumAgeDays)
    {
        var f = CreateFixture();

        var minimumAge = TimeSpan.FromDays(minimumAgeDays);

        f.ServerOptions.SoftDelete.MinimumPurgeAge =
            minimumAge;

        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            "credentials.purge.admin");

        var cutoff = Now - minimumAge;

        var credential = CreateDeletedCredential(
            f,
            user,
            deletedAt: cutoff,
            version: 9);

        if (revoked)
        {
            credential.Revoke(Now.AddDays(-1));
        }

        var key = SetupLifecycleCredentialLookup(
            f, context, credential);

        f.CredentialStore
            .Setup(x => x.PurgeAsync(
                key,
                9,
                cutoff,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        var ct = TestContext.Current.CancellationToken;

        var result = await f.Sut.PurgeAsync(
            context, credential.Id, ct);

        result.IsSuccess.Should().BeTrue();
        result.Error.Should().BeNull();

        f.CredentialStore.Verify(
            x => x.GetAsync(key, ct),
            Times.Once);

        f.CredentialStore.Verify(
            x => x.PurgeAsync(key, 9, cutoff, ct),
            Times.Once);

        f.AtomicExecutor.Verify(
            x => x.ExecuteAsync<CredentialActionResult>(
                It.IsAny<Func<CancellationToken, Task<CredentialActionResult>>>(),
                ct),
            Times.Once);

        f.UserRuntime.Verify(
            x => x.TryAcquireAuthenticationFenceAsync(
                context.ResourceTenant,
                user,
                0,
                ct),
            Times.Once);

        f.CredentialStore.VerifyNoOtherCalls();
        f.Hasher.VerifyNoOtherCalls();
        f.SessionStore.VerifyNoOtherCalls();
        f.SecurityManager.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(29)]
    public async Task PurgeAsync_WhenRetentionPeriodNotElapsed_ThrowsConflict(int deletedDaysAgo)
    {
        var f = CreateFixture();

        f.ServerOptions.SoftDelete.MinimumPurgeAge =
            TimeSpan.FromDays(30);

        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            "credentials.purge.admin");

        var credential = CreateDeletedCredential(
            f,
            user,
            deletedAt: Now.AddDays(-deletedDaysAgo),
            version: 5);

        var key = SetupLifecycleCredentialLookup(
            f, context, credential);

        var ct = TestContext.Current.CancellationToken;

        var act = () => f.Sut.PurgeAsync(
            context, credential.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should()
            .Be("purge_retention_period_not_elapsed");

        f.CredentialStore.Verify(
            x => x.GetAsync(key, ct),
            Times.Once);

        f.CredentialStore.VerifyNoOtherCalls();
        f.HistoryStore.VerifyNoOtherCalls();
        f.SessionStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenAuthenticationFenceCannotBeAcquired_ThrowsConflict(bool purge)
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            purge
                ? "credentials.purge.admin"
                : "credentials.restore.admin");

        const long securityVersion = 17;

        f.UserRuntime
            .Setup(x => x.GetAsync(
                context.ResourceTenant,
                user,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UserRuntimeRecord
            {
                UserKey = user,
                Exists = true,
                IsDeleted = false,
                IsActive = true,
                CanAuthenticate = true,
                SecurityVersion = securityVersion
            });

        f.UserRuntime
            .Setup(x => x.TryAcquireAuthenticationFenceAsync(
                context.ResourceTenant,
                user,
                securityVersion,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(false);

        var id = Guid.NewGuid();

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeAsync(context, id, ct)
            : f.Sut.RestoreAsync(context, id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConflictException>();

        exception.Which.Code.Should()
            .Be("authentication_security_state_changed");

        f.UserRuntime.Verify(
            x => x.GetAsync(
                context.ResourceTenant,
                user,
                ct),
            Times.Once);

        f.UserRuntime.Verify(
            x => x.TryAcquireAuthenticationFenceAsync(
                context.ResourceTenant,
                user,
                securityVersion,
                ct),
            Times.Once);

        f.CredentialStoreFactory.VerifyNoOtherCalls();
        f.CredentialStore.VerifyNoOtherCalls();
        f.HistoryStore.VerifyNoOtherCalls();
        f.SessionStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task LifecycleOperation_WhenOwnerUnavailable_DoesNotAcquireFenceOrAccessStore(bool purge, bool ownerDeleted)
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            purge
                ? "credentials.purge.admin"
                : "credentials.restore.admin");

        f.UserRuntime
            .Setup(x => x.GetAsync(
                context.ResourceTenant,
                user,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(ownerDeleted
                ? new UserRuntimeRecord
                {
                    UserKey = user,
                    Exists = true,
                    IsDeleted = true,
                    IsActive = false,
                    CanAuthenticate = false,
                    SecurityVersion = 5
                }
                : null);

        var id = Guid.NewGuid();

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeAsync(context, id, ct)
            : f.Sut.RestoreAsync(context, id, ct);

        await act.Should()
            .ThrowAsync<UAuthException>();

        f.UserRuntime.Verify(
            x => x.GetAsync(
                context.ResourceTenant,
                user,
                ct),
            Times.Once);

        f.UserRuntime.Verify(
            x => x.TryAcquireAuthenticationFenceAsync(
                It.IsAny<TenantKey>(),
                It.IsAny<UserKey>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.CredentialStoreFactory.VerifyNoOtherCalls();
        f.CredentialStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenOwnerSuspended_AllowsManagement(bool purge)
    {
        var f = CreateFixture();

        f.ServerOptions.SoftDelete.MinimumPurgeAge =
            TimeSpan.Zero;

        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            purge
                ? "credentials.purge.admin"
                : "credentials.restore.admin");

        f.UserRuntime
            .Setup(x => x.GetAsync(
                context.ResourceTenant,
                user,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UserRuntimeRecord
            {
                UserKey = user,
                Exists = true,
                IsDeleted = false,
                IsActive = false,
                CanAuthenticate = false,
                SecurityVersion = 12
            });

        var credential = CreateDeletedCredential(
            f, user, version: 4);

        var key = SetupLifecycleCredentialLookup(
            f, context, credential);

        if (purge)
        {
            f.CredentialStore
                .Setup(x => x.PurgeAsync(
                    key,
                    4,
                    Now,
                    It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);
        }
        else
        {
            f.CredentialStore
                .Setup(x => x.GetByUserAsync(
                    user,
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(Array.Empty<PasswordCredential>());

            f.CredentialStore
                .Setup(x => x.RestoreAsync(
                    key,
                    4,
                    Now,
                    It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);
        }

        var ct = TestContext.Current.CancellationToken;

        var result = purge
            ? await f.Sut.PurgeAsync(
                context, credential.Id, ct)
            : await f.Sut.RestoreAsync(
                context, credential.Id, ct);

        result.IsSuccess.Should().BeTrue();

        f.UserRuntime.Verify(
            x => x.TryAcquireAuthenticationFenceAsync(
                context.ResourceTenant,
                user,
                12,
                ct),
            Times.Once);

        if (purge)
        {
            f.CredentialStore.Verify(
                x => x.PurgeAsync(key, 4, Now, ct),
                Times.Once);
        }
        else
        {
            f.CredentialStore.Verify(
                x => x.RestoreAsync(key, 4, Now, ct),
                Times.Once);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenStoreReportsConcurrencyConflict_PropagatesFailure(bool purge)
    {
        var f = CreateFixture();

        f.ServerOptions.SoftDelete.MinimumPurgeAge =
            TimeSpan.Zero;

        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            purge
                ? "credentials.purge.admin"
                : "credentials.restore.admin");

        var credential = CreateDeletedCredential(
            f, user, version: 6);

        var key = SetupLifecycleCredentialLookup(
            f, context, credential);

        var failure = new UAuthConcurrencyException(
            "entity_concurrency_conflict");

        if (purge)
        {
            f.CredentialStore
                .Setup(x => x.PurgeAsync(
                    key,
                    6,
                    Now,
                    It.IsAny<CancellationToken>()))
                .ThrowsAsync(failure);
        }
        else
        {
            f.CredentialStore
                .Setup(x => x.GetByUserAsync(
                    user,
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(Array.Empty<PasswordCredential>());

            f.CredentialStore
                .Setup(x => x.RestoreAsync(
                    key,
                    6,
                    Now,
                    It.IsAny<CancellationToken>()))
                .ThrowsAsync(failure);
        }

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeAsync(context, credential.Id, ct)
            : f.Sut.RestoreAsync(context, credential.Id, ct);

        var exception = await act.Should()
            .ThrowAsync<UAuthConcurrencyException>();

        exception.Which.Should().BeSameAs(failure);

        f.CredentialStore.Verify(
            x => x.SaveAsync(
                It.IsAny<PasswordCredential>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        if (purge)
        {
            f.HistoryStore.Verify(
                x => x.DeleteByCredentialAsync(key, ct),
                Times.Once);
        }

        f.HistoryStore.VerifyNoOtherCalls();
        f.SessionStore.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenAccessDenied_DoesNotExecuteCommand(bool purge)
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            purge
                ? "credentials.purge.admin"
                : "credentials.restore.admin");

        f.AccessOrchestrator
            .Setup(x => x.ExecuteAsync(
                context,
                It.IsAny<AccessCommand<CredentialActionResult>>(),
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(new UnauthorizedAccessException());

        var id = Guid.NewGuid();

        var ct = TestContext.Current.CancellationToken;

        Func<Task> act = () => purge
            ? f.Sut.PurgeAsync(context, id, ct)
            : f.Sut.RestoreAsync(context, id, ct);

        await act.Should()
            .ThrowAsync<UnauthorizedAccessException>();

        f.AtomicExecutor.VerifyNoOtherCalls();
        f.UserRuntime.VerifyNoOtherCalls();
        f.CredentialStoreFactory.VerifyNoOtherCalls();
        f.CredentialStore.VerifyNoOtherCalls();
        f.HistoryStore.VerifyNoOtherCalls();
        f.SessionStore.VerifyNoOtherCalls();
        f.Clock.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LifecycleOperation_WhenCancelled_DoesNotExecuteCommand(bool purge)
    {
        var f = CreateFixture();
        var user = UserKey.New();

        var context = TestAccessContext.ForUser(
            user,
            purge
                ? "credentials.purge.admin"
                : "credentials.restore.admin");

        var id = Guid.NewGuid();

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Func<Task> act = () => purge
            ? f.Sut.PurgeAsync(context, id, cts.Token)
            : f.Sut.RestoreAsync(context, id, cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        f.AccessOrchestrator.VerifyNoOtherCalls();
        f.AtomicExecutor.VerifyNoOtherCalls();
        f.UserRuntime.VerifyNoOtherCalls();
        f.CredentialStoreFactory.VerifyNoOtherCalls();
        f.CredentialStore.VerifyNoOtherCalls();
        f.HistoryStore.VerifyNoOtherCalls();
        f.SessionStore.VerifyNoOtherCalls();
        f.Clock.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ChangeSecretAsync_Admin_WhenPreserveAll_DoesNotRevokeSessionChains()
    {
        var f = CreateFixture();

        var actor = UserKey.New();
        var target = UserKey.New();

        var context = TestAccessContext.ForTargetUser(
            actor,
            target,
            UAuthActions.Credentials.ChangeAdmin);

        SetupSuccessfulChange(f, target);

        f.CredentialSessionPolicy
            .Setup(x => x.Resolve(CredentialChangeReason.AdminChange))
            .Returns(CredentialSessionBehavior.PreserveAll);

        var result = await f.Sut.ChangeSecretAsync(
            context,
            new ChangeCredentialRequest
            {
                CurrentSecret = null,
                NewSecret = "new-password"
            },
            TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();

        f.CredentialSessionPolicy.Verify(
            x => x.Resolve(CredentialChangeReason.AdminChange),
            Times.Once);

        f.SessionStoreFactory.Verify(
            x => x.Create(It.IsAny<TenantKey>()),
            Times.Never);

        f.SessionStore.VerifyNoOtherCalls();

        f.RefreshTokenStoreFactory.Verify(
            x => x.Create(It.IsAny<TenantKey>()),
            Times.Never);

        f.RefreshTokenStore.VerifyNoOtherCalls();
    }


    // ---------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------

    private static LoginIdentifierResolution CreateResolution(AccessContext context, string identifier, UserKey userKey)
    {
        return new LoginIdentifierResolution
        {
            Tenant = context.ResourceTenant,
            UserKey = userKey,
            RawIdentifier = identifier,
            NormalizedIdentifier = identifier,
            BuiltInType = UserIdentifierType.Email,
            IsVerified = true
        };
    }

    private static PasswordCredential CreateCredential(UserKey user, PasswordHash hash, Guid? id = null, long version = 0)
    {
        return PasswordCredential.FromProjection(
            id: id ?? Guid.NewGuid(),
            tenant: TenantKey.Single,
            userKey: user,
            secretHash: hash,
            security: CredentialSecurityState.Active(),
            metadata: new CredentialMetadata(),
            createdAt: Now.AddDays(-10),
            updatedAt: null,
            deletedAt: null,
            version: version);
    }

    private static void SetupSuccessfulChange(
        Fixture f,
        UserKey user)
    {
        var credential = CreateCredential(
            user,
            f.OldPasswordHash,
            version: 3);

        f.CredentialStore
            .Setup(x => x.GetByUserAsync(
                user,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new[] { credential });

        f.Hasher
            .Setup(x => x.Verify(
                f.OldPasswordHash,
                "current-password"))
            .Returns(true);

        f.Hasher
            .Setup(x => x.Verify(
                f.OldPasswordHash,
                "new-password"))
            .Returns(false);

        f.Hasher
            .Setup(x => x.Hash("new-password"))
            .Returns(f.NewPasswordHash);

        f.CredentialStore
            .Setup(x => x.SaveAsync(
                It.Is<PasswordCredential>(c =>
                    c.SecretHash == f.NewPasswordHash),
                3,
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);
    }

    private static PasswordCredential CreateDeletedCredential(
    Fixture f,
    UserKey user,
    DateTimeOffset? deletedAt = null,
    long version = 0)
    {
        var credential = CreateCredential(
            user,
            f.OldPasswordHash,
            version: version);

        credential.MarkDeleted(
            deletedAt ?? Now.AddDays(-5));

        return credential;
    }

    private static CredentialKey SetupLifecycleCredentialLookup(
        Fixture f,
        AccessContext context,
        PasswordCredential credential)
    {
        var key = new CredentialKey(
            context.ResourceTenant,
            credential.Id);

        f.CredentialStore
            .Setup(x => x.GetAsync(
                key,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(credential);

        return key;
    }

    private static void VerifyNoCredentialLifecycleWrites(Fixture f)
    {
        f.CredentialStore.Verify(
            x => x.RestoreAsync(
                It.IsAny<CredentialKey>(),
                It.IsAny<long>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.CredentialStore.Verify(
            x => x.PurgeAsync(
                It.IsAny<CredentialKey>(),
                It.IsAny<long>(),
                It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()),
            Times.Never);

        f.CredentialStore.Verify(
            x => x.SaveAsync(
                It.IsAny<PasswordCredential>(),
                It.IsAny<long>(),
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task DeleteAsync_Concurrent_stale_write_and_repeat_do_not_observe_another_removal()
    {
        var observations = new List<IAuthEventContext>();
        var f = CreateFixture(CaptureEvents(observations));
        var user = UserKey.New();
        var context = TestAccessContext.ForTargetUser(UserKey.New(), user, UAuthActions.Credentials.DeleteAdmin);
        var credential = CreateCredential(user, f.OldPasswordHash);
        var key = new CredentialKey(context.ResourceTenant, credential.Id);
        var request = new DeleteCredentialRequest { Id = credential.Id };
        var ct = TestContext.Current.CancellationToken;
        var actual = new InMemoryPasswordCredentialStoreFactory(new InMemoryAtomicContextAccessor()).Create(context.ResourceTenant);
        await actual.AddAsync(credential, ct);
        var firstRead = new AsyncOperationGate("first credential snapshot", TimeSpan.FromSeconds(10));
        var reads = 0;
        f.CredentialStore.Setup(x => x.GetAsync(key, It.IsAny<CancellationToken>()))
            .Returns(async (CredentialKey requested, CancellationToken token) =>
            {
                var snapshot = await actual.GetAsync(requested, token);
                if (Interlocked.Increment(ref reads) == 1)
                    await firstRead.ReachAsync(token);
                return snapshot;
            });
        f.CredentialStore.Setup(x => x.DeleteAsync(key, It.IsAny<long>(), Now, It.IsAny<CancellationToken>()))
            .Returns((CredentialKey requested, long version, DateTimeOffset now, CancellationToken token) =>
                actual.DeleteAsync(requested, version, now, token));

        var stale = f.Sut.DeleteAsync(context, request, ct);
        try
        {
            await firstRead.WaitUntilReachedAsync(ct);
            Assert.True((await f.Sut.DeleteAsync(context, request, ct)).IsSuccess);
        }
        finally
        {
            firstRead.Release();
            await Assert.ThrowsAsync<UAuthConcurrencyException>(() => stale);
        }

        Assert.True((await f.Sut.DeleteAsync(context, request, ct)).IsSuccess);
        var occurrence = Assert.IsType<CredentialRemovedContext>(Assert.Single(observations));
        Assert.Equal(user, occurrence.SubjectUserKey);
        Assert.Equal(context.ResourceTenant, occurrence.Tenant);
        Assert.Equal(CredentialType.Password, occurrence.CredentialType);
        Assert.True((await actual.GetAsync(key, ct))!.IsDeleted);
    }

    private static UAuthEvents CaptureEvents(List<IAuthEventContext> observations)
        => new()
        {
            OnAnyEvent = context =>
            {
                observations.Add(context);
                return Task.CompletedTask;
            }
        };

    private static Fixture CreateFixture(UAuthEvents? events = null)
        => new(events);

    private sealed class Fixture
    {
        public Mock<IAccessOrchestrator> AccessOrchestrator { get; }
            = new(MockBehavior.Strict);

        public Mock<IPasswordCredentialStoreFactory> CredentialStoreFactory { get; }
            = new(MockBehavior.Strict);

        public Mock<IPasswordCredentialStore> CredentialStore { get; }
            = new(MockBehavior.Strict);

        public Mock<IAuthenticationSecurityManager> SecurityManager { get; }
            = new(MockBehavior.Strict);

        public Mock<IOpaqueTokenGenerator> TokenGenerator { get; }
            = new(MockBehavior.Strict);

        public Mock<INumericCodeGenerator> NumericCodeGenerator { get; }
            = new(MockBehavior.Strict);

        public Mock<IUAuthPasswordHasher> Hasher { get; }
            = new(MockBehavior.Strict);

        public Mock<ITokenHasher> TokenHasher { get; }
            = new(MockBehavior.Strict);

        public Mock<ILoginIdentifierResolver> IdentifierResolver { get; }
            = new(MockBehavior.Strict);

        public Mock<ICredentialResetNotifier> ResetNotifier { get; }
            = new(MockBehavior.Strict);

        public Mock<ISessionStoreFactory> SessionStoreFactory { get; }
            = new(MockBehavior.Strict);

        public Mock<ISessionStore> SessionStore { get; }
            = new(MockBehavior.Strict);

        public Mock<ICredentialSessionPolicy> CredentialSessionPolicy { get; }
            = new(MockBehavior.Strict);

        public Mock<IUAuthAtomicExecutor> AtomicExecutor { get; }
            = new(MockBehavior.Strict);

        public Mock<IPasswordHistoryStoreFactory> HistoryStoreFactory { get; }
            = new(MockBehavior.Strict);

        public Mock<IPasswordHistoryStore> HistoryStore { get; }
            = new(MockBehavior.Strict);

        public Mock<IPasswordPolicyContextProvider> PasswordContextProvider { get; }
            = new(MockBehavior.Strict);

        public Mock<IPasswordValidationPipeline> PasswordPipeline { get; }
            = new(MockBehavior.Strict);

        public Mock<IEffectiveServerOptionsProvider> EffectiveOptionsProvider { get; }
            = new(MockBehavior.Strict);

        public Mock<IUserRuntimeStateProvider> UserRuntime { get; }
            = new(MockBehavior.Strict);

        public Mock<IRefreshTokenStoreFactory> RefreshTokenStoreFactory { get; }
            = new(MockBehavior.Strict);

        public Mock<IRefreshTokenStore> RefreshTokenStore { get; }
            = new(MockBehavior.Strict);

        public UAuthServerOptions ServerOptions { get; }
            = TestServerOptions.Default();

        public Mock<IClock> Clock { get; }
            = new(MockBehavior.Strict);

        public PasswordHash OldPasswordHash { get; }
            = PasswordHash.Create("test", "old-hash");

        public PasswordHash NewPasswordHash { get; }
            = PasswordHash.Create("test", "new-hash");

        public CredentialManagementService Sut { get; }

        private void SetUpLifecycleExecution<TResult>()
        {
            AccessOrchestrator
                .Setup(x => x.ExecuteAsync(It.IsAny<AccessContext>(), It.IsAny<AccessCommand<TResult>>(), It.IsAny<CancellationToken>()))
                .Returns<AccessContext, AccessCommand<TResult>, CancellationToken>((_, command, ct) => command.ExecuteAsync(ct));

            AtomicExecutor
                .Setup(x => x.ExecuteAsync(It.IsAny<Func<CancellationToken, Task<TResult>>>(), It.IsAny<CancellationToken>()))
                .Returns<Func<CancellationToken, Task<TResult>>, CancellationToken>((action, ct) => action(ct));
        }

        public Fixture(UAuthEvents? events)
        {
            Clock
                .SetupGet(x => x.UtcNow)
                .Returns(Now);

            AccessOrchestrator
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<AccessContext>(),
                    It.IsAny<AccessCommand<CredentialsGetResult>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<AccessContext,
                    AccessCommand<CredentialsGetResult>,
                    CancellationToken>(
                    (_, command, ct) => command.ExecuteAsync(ct));

            AccessOrchestrator
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<AccessContext>(),
                    It.IsAny<AccessCommand<CredentialAddResult>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<AccessContext,
                    AccessCommand<CredentialAddResult>,
                    CancellationToken>(
                    (_, command, ct) => command.ExecuteAsync(ct));

            AccessOrchestrator
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<AccessContext>(),
                    It.IsAny<AccessCommand<CredentialChangeResult>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<AccessContext,
                    AccessCommand<CredentialChangeResult>,
                    CancellationToken>(
                    (_, command, ct) => command.ExecuteAsync(ct));

            AccessOrchestrator
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<AccessContext>(),
                    It.IsAny<AccessCommand<CredentialActionResult>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<AccessContext,
                    AccessCommand<CredentialActionResult>,
                    CancellationToken>(
                    (_, command, ct) => command.ExecuteAsync(ct));

            AccessOrchestrator
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<AccessContext>(),
                    It.IsAny<AccessCommand<CredentialBeginResetResult>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<AccessContext,
                    AccessCommand<CredentialBeginResetResult>,
                    CancellationToken>(
                    (_, command, ct) => command.ExecuteAsync(ct));

            CredentialStoreFactory
                .Setup(x => x.Create(It.IsAny<TenantKey>()))
                .Returns(CredentialStore.Object);

            SetUpLifecycleExecution<(CredentialAddResult, UserKey?)>();
            SetUpLifecycleExecution<(CredentialChangeResult, UserKey?)>();
            SetUpLifecycleExecution<(CredentialActionResult, UserKey?)>();
            SetUpLifecycleExecution<(CredentialActionResult, UserKey?, CredentialType?)>();

            SessionStoreFactory
                .Setup(x => x.Create(It.IsAny<TenantKey>()))
                .Returns(SessionStore.Object);

            SessionStore
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<Func<CancellationToken, Task>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<Func<CancellationToken, Task>, CancellationToken>(
                    (action, ct) => action(ct));

            RefreshTokenStoreFactory
                .Setup(x => x.Create(It.IsAny<TenantKey>()))
                .Returns(RefreshTokenStore.Object);

            RefreshTokenStore
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<Func<CancellationToken, Task>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<Func<CancellationToken, Task>, CancellationToken>(
                    (action, ct) => action(ct));

            RefreshTokenStore
                .Setup(x => x.RevokeAllForUserAsync(
                    It.IsAny<UserKey>(),
                    It.IsAny<DateTimeOffset>(),
                    It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);

            CredentialSessionPolicy
                .Setup(x => x.Resolve(CredentialChangeReason.SelfChange))
                .Returns(CredentialSessionBehavior.PreserveCurrent);

            CredentialSessionPolicy
                .Setup(x => x.Resolve(CredentialChangeReason.AdminChange))
                .Returns(CredentialSessionBehavior.RevokeAll);

            CredentialSessionPolicy
                .Setup(x => x.Resolve(CredentialChangeReason.Recovery))
                .Returns(CredentialSessionBehavior.RevokeAll);

            AtomicExecutor
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<Func<CancellationToken, Task<CredentialChangeResult>>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<Func<CancellationToken, Task<CredentialChangeResult>>, CancellationToken>(
                    (action, ct) => action(ct));

            AtomicExecutor
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<Func<CancellationToken, Task<CredentialActionResult>>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<Func<CancellationToken, Task<CredentialActionResult>>, CancellationToken>(
                    (action, ct) => action(ct));

            AtomicExecutor
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<Func<CancellationToken, Task<CredentialAddResult>>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<Func<CancellationToken, Task<CredentialAddResult>>,
                    CancellationToken>(
                    (action, ct) => action(ct));

            AtomicExecutor
                .Setup(x => x.ExecuteAsync<CredentialActionResult>(
                    It.IsAny<Func<CancellationToken, Task<CredentialActionResult>>>(),
                    UAuthAtomicRequirement.Serializable,
                    It.IsAny<CancellationToken>()))
                .Returns<
                    Func<CancellationToken, Task<CredentialActionResult>>,
                    UAuthAtomicRequirement,
                    CancellationToken>(
                    (action, _, ct) => action(ct));

            UserRuntime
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

            UserRuntime
                .Setup(x => x.TryAcquireAuthenticationFenceAsync(
                    It.IsAny<TenantKey>(),
                    It.IsAny<UserKey>(),
                    It.IsAny<long>(),
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(true);

            HistoryStoreFactory
                .Setup(x => x.Create(It.IsAny<TenantKey>()))
                .Returns(HistoryStore.Object);

            HistoryStore
                .Setup(x => x.PruneAsync(
                    It.IsAny<CredentialKey>(),
                    It.IsAny<int>(),
                    It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);

            HistoryStore
                .Setup(x => x.DeleteByCredentialAsync(
                    It.IsAny<CredentialKey>(),
                    It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);

            PasswordContextProvider
                .Setup(x => x.CreateAsync(
                    It.IsAny<TenantKey>(),
                    It.IsAny<UserKey>(),
                    It.IsAny<string>(),
                    It.IsAny<CancellationToken>()))
                .Returns<TenantKey, UserKey, string, CancellationToken>(
                    (tenant, user, password, ct) =>
                        Task.FromResult(new PasswordPolicyContext
                        {
                            Password = password
                        }));

            PasswordPipeline
                .Setup(x => x.ValidateAsync(
                    It.IsAny<PasswordValidationRequest>(),
                    It.IsAny<EffectivePasswordPolicyOptions>(),
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(PasswordPolicyResult.Success());

            var options = Options.Create(ServerOptions);

            var limiter = new UAuthPasswordHashLimiter(Microsoft.Extensions.Options.Options.Create(TestServerOptions.Default()));

            EffectiveOptionsProvider
                .Setup(x => x.GetEffective(
                    It.IsAny<TenantKey>(),
                    It.IsAny<UAuthApplicationProfile>()))
                .Returns((TenantKey tenant, UAuthApplicationProfile profile) =>
                    new EffectiveUAuthServerOptions
                    {
                        Mode = UAuthMode.PureOpaque,
                        Options = options.Value.Clone()
                    });

            var passwordWriter = new PasswordCredentialWriter(
                PasswordPipeline.Object,
                CredentialStoreFactory.Object,
                HistoryStoreFactory.Object,
                Hasher.Object,
                limiter);

            Sut = new CredentialManagementService(
                AccessOrchestrator.Object,
                CredentialStoreFactory.Object,
                SecurityManager.Object,
                TokenGenerator.Object,
                NumericCodeGenerator.Object,
                Hasher.Object,
                TokenHasher.Object,
                IdentifierResolver.Object,
                SessionStoreFactory.Object,
                RefreshTokenStoreFactory.Object,
                ResetNotifier.Object,
                CredentialSessionPolicy.Object,
                AtomicExecutor.Object,
                passwordWriter,
                HistoryStoreFactory.Object,
                PasswordContextProvider.Object,
                EffectiveOptionsProvider.Object,
                limiter,
                UserRuntime.Object,
                options,
                Clock.Object,
                events is null ? null : UAuthEventDispatcherTests.CreateOptionsDispatcher(events));
        }
    }
}
