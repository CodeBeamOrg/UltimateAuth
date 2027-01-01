using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Credentials;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.Credentials.Reference;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Tests.Integration.Infrastructure;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.Tests.Integration;

public sealed class CredentialManagementTests
{
    [Fact]
    public async Task Concurrent_reset_attempts_accept_one_proof_and_publish_one_completion()
    {
        var ct = TestContext.Current.CancellationToken;
        var gate = new AsyncOperationGate("validated reset before atomic execution", TimeSpan.FromSeconds(20));
        var armGate = 0;
        var observed = new ConcurrentQueue<PasswordResetCompletedContext>();
        var notifier = new TestResetNotifier();
        using var factory = AuthServerFactory.Create(options =>
        {
            options.Events.On<PasswordResetCompletedContext>(_ => throw new InvalidOperationException("observer failure"));
            options.Events.On<PasswordResetCompletedContext>(context =>
            {
                observed.Enqueue(context);
                return Task.CompletedTask;
            });
        }, services =>
        {
            services.RemoveAll<ICredentialResetNotifier>();
            services.AddSingleton<ICredentialResetNotifier>(notifier);

            var original = services.Last(x => x.ServiceType == typeof(IUAuthAtomicExecutor));
            services.RemoveAll<IUAuthAtomicExecutor>();
            services.Add(new ServiceDescriptor(typeof(IUAuthAtomicExecutor), sp =>
            {
                var inner = original.ImplementationInstance ?? original.ImplementationFactory?.Invoke(sp)
                    ?? ActivatorUtilities.CreateInstance(sp, original.ImplementationType!);
                return new ResetGateExecutor((IUAuthAtomicExecutor)inner, gate,
                    () => Interlocked.Exchange(ref armGate, 0) == 1);
            }, original.Lifetime));
        });

        var user = await factory.CreateLoginUserAsync(ct: ct);
        using var authenticated = CreateClient(factory);
        await AuthenticateAsync(authenticated, user);
        using var first = CreateClient(factory);
        using var second = CreateClient(factory);
        using var begin = await BeginResetAsync(first, "/auth/me/credentials/reset/begin", user.Identifier);
        Assert.Equal(HttpStatusCode.OK, begin.StatusCode);
        Assert.Empty(observed);
        var proof = Assert.Single(notifier.Notifications).Token;
        var losingSecret = $"Lost-{Guid.NewGuid():N}!";
        var winningSecret = $"Won-{Guid.NewGuid():N}!";
        const string complete = "/auth/me/credentials/reset/complete";
        Volatile.Write(ref armGate, 1);
        var losingAttempt = CompleteResetAsync(first, complete, user.Identifier, proof, losingSecret);
        try
        {
            await gate.WaitUntilReachedAsync(ct);
            using var winningResponse = await CompleteResetAsync(second, complete, user.Identifier, proof, winningSecret);
            Assert.Equal(HttpStatusCode.OK, winningResponse.StatusCode);
        }
        finally
        {
            gate.Release();
            using var losingResponse = await losingAttempt;
            await AssertResetFailureAsync(losingResponse);
        }

        Assert.Equal(user.UserKey, Assert.Single(observed).SubjectUserKey);
        await AssertPasswordAsync(factory, user, winningSecret);
        await AssertPasswordRejectedAsync(factory, user, losingSecret);
        using var scope = factory.Services.CreateScope();
        var sessions = scope.ServiceProvider.GetRequiredService<ISessionStoreFactory>().Create(TenantKeys.Single);
        var chains = await sessions.GetChainsByUserAsync(user.UserKey, ct: ct);
        Assert.NotEmpty(chains);
        Assert.All(chains, chain => Assert.True(chain.IsRevoked));
    }

    private sealed class ResetGateExecutor(IUAuthAtomicExecutor inner, AsyncOperationGate gate, Func<bool> takeGate)
        : IUAuthAtomicExecutor
    {
        public Task ExecuteAsync(Func<CancellationToken, Task> operation, CancellationToken ct = default)
            => inner.ExecuteAsync(operation, ct);

        public async Task<TResult> ExecuteAsync<TResult>(Func<CancellationToken, Task<TResult>> operation, CancellationToken ct = default)
        {
            if (takeGate())
                await gate.ReachAsync(ct);

            return await inner.ExecuteAsync(operation, ct);
        }

        public Task ExecuteAsync(Func<CancellationToken, Task> operation, UAuthAtomicRequirement requirement, CancellationToken ct = default)
            => inner.ExecuteAsync(operation, requirement, ct);

        public Task<TResult> ExecuteAsync<TResult>(Func<CancellationToken, Task<TResult>> operation, UAuthAtomicRequirement requirement, CancellationToken ct = default)
            => inner.ExecuteAsync(operation, requirement, ct);
    }

    [Fact]
    public async Task AnonymousReset_WithValidToken_ChangesPassword()
    {
        var notifier = new TestResetNotifier();
        var observations = new ResetObservations();
        var generic = new List<PasswordResetCompletedContext>();

        using var factory = AuthServerFactory.Create(options =>
        {
            options.Events.On<PasswordResetCompletedContext>(_ => throw new InvalidOperationException("observer failure"));
            options.Events.On<PasswordResetCompletedContext>(context =>
            {
                generic.Add(context);
                return Task.CompletedTask;
            });
        }, services =>
        {
            services.RemoveAll<ICredentialResetNotifier>();
            services.AddSingleton<ICredentialResetNotifier>(notifier);
            services.AddSingleton(observations);
            services.AddUAuthEventHandler<PasswordResetCompletedContext, ResetHandler>();
            services.AddUAuthEventHandler<ResetCatchAll>();
        });

        factory.Clock.Reset();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(factory);

        var beginResponse = await client.PostAsJsonAsync(
            "/auth/me/credentials/reset/begin",
            new BeginResetCredentialRequest
            {
                Identifier = user.Identifier,
                CredentialType = CredentialType.Password,
                ResetCodeType = ResetCodeType.Token
            }, cancellationToken: TestContext.Current.CancellationToken);

        beginResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        Assert.Empty(observations.All);

        var notification = notifier.Notifications
            .Should()
            .ContainSingle(x => x.UserKey == user.UserKey)
            .Subject;

        var newPassword = $"Changed-{Guid.NewGuid():N}!";
        var rejected = await CompleteResetAsync(client, "/auth/me/credentials/reset/complete", user.Identifier,
            "invalid-proof", newPassword);
        await AssertResetFailureAsync(rejected);
        Assert.Empty(observations.All);

        var completeResponse = await client.PostAsJsonAsync(
            "/auth/me/credentials/reset/complete",
            new CompleteResetCredentialRequest
            {
                Identifier = user.Identifier,
                CredentialType = CredentialType.Password,
                ResetToken = notification.Token,
                NewSecret = newPassword
            }, cancellationToken: TestContext.Current.CancellationToken);

        completeResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        var occurrence = Assert.IsType<PasswordResetCompletedContext>(Assert.Single(observations.All));
        Assert.Equal(user.UserKey, occurrence.SubjectUserKey);
        Assert.Equal(notification.Tenant, occurrence.Tenant);
        Assert.Same(occurrence, Assert.Single(observations.Typed));
        Assert.Same(occurrence, Assert.Single(generic));

        var replay = await CompleteResetAsync(client, "/auth/me/credentials/reset/complete", user.Identifier,
            notification.Token, $"Replay-{Guid.NewGuid():N}!");
        await AssertResetFailureAsync(replay);
        Assert.Single(observations.All);

        // Credential'ın gerçekten değiştiğini doğrula.
        using var scope = factory.Services.CreateScope();

        var storeFactory = scope.ServiceProvider
            .GetRequiredService<IPasswordCredentialStoreFactory>();

        var hasher = scope.ServiceProvider
            .GetRequiredService<IUAuthPasswordHasher>();

        var store = storeFactory.Create(notification.Tenant);

        var credentials = await store.GetByUserAsync(user.UserKey, TestContext.Current.CancellationToken);

        var password = credentials
            .OfType<PasswordCredential>()
            .Single();

        hasher.Verify(password.SecretHash, newPassword)
            .Should().BeTrue();

        hasher.Verify(password.SecretHash, user.Secret)
            .Should().BeFalse();
    }

    private sealed class ResetObservations
    {
        public List<IAuthEventContext> All { get; } = [];
        public List<PasswordResetCompletedContext> Typed { get; } = [];
    }

    private sealed class ResetHandler(ResetObservations observations) : IUAuthEventHandler<PasswordResetCompletedContext>
    {
        public Task HandleAsync(PasswordResetCompletedContext context, CancellationToken cancellationToken)
        {
            observations.Typed.Add(context);
            return Task.CompletedTask;
        }
    }

    private sealed class ResetCatchAll(ResetObservations observations) : IUAuthEventHandler
    {
        public Task HandleAsync(IAuthEventContext context, CancellationToken cancellationToken)
        {
            observations.All.Add(context);
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task AnonymousBeginReset_UnknownIdentifier_ShouldNotRevealUser()
    {
        var notifier = new TestResetNotifier();

        using var factory = CreateFactory(notifier);
        factory.Clock.Reset();

        using var client = CreateClient(factory);

        var response = await BeginResetAsync(
            client,
            "/auth/me/credentials/reset/begin",
            $"unknown-{Guid.NewGuid():N}");

        response.StatusCode.Should().Be(HttpStatusCode.OK);
        notifier.Notifications.Should().BeEmpty();
    }

    [Fact]
    public async Task AdminBeginReset_TargetMismatch_ShouldRejectWithoutNotification()
    {
        var notifier = new TestResetNotifier();

        using var factory = CreateFactory(notifier);
        factory.Clock.Reset();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var target = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var other = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await factory.GrantPermissionsAsync(
            admin.UserKey,
            [UAuthActions.Credentials.BeginResetAdmin], TestContext.Current.CancellationToken);

        using var client = CreateClient(factory);
        await AuthenticateAsync(client, admin);

        var response = await BeginResetAsync(
            client,
            $"/auth/admin/users/{target.UserKey.Value}/credentials/reset/begin",
            other.Identifier);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        notifier.Notifications.Should().BeEmpty();

        await AssertPasswordAsync(factory, other, other.Secret);
    }

    [Fact]
    public async Task AdminBeginReset_ValidTarget_ShouldNotifyTarget()
    {
        var notifier = new TestResetNotifier();

        using var factory = CreateFactory(notifier);
        factory.Clock.Reset();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var target = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await factory.GrantPermissionsAsync(
            admin.UserKey,
            [UAuthActions.Credentials.BeginResetAdmin], TestContext.Current.CancellationToken);

        using var client = CreateClient(factory);
        await AuthenticateAsync(client, admin);

        var response = await BeginResetAsync(
            client,
            $"/auth/admin/users/{target.UserKey.Value}/credentials/reset/begin",
            target.Identifier);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content
            .ReadFromJsonAsync<CredentialBeginResetResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.ExpiresAt.Should().BeAfter(factory.Clock.UtcNow);

        notifier.Notifications.Should()
            .ContainSingle(x => x.UserKey == target.UserKey);

        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        body.Should().NotContain(
            notifier.Notifications.Single().Token);
    }

    [Fact]
    public async Task AdminCompleteReset_TargetMismatch_ShouldNotChangeOtherPassword()
    {
        var notifier = new TestResetNotifier();

        using var factory = CreateFactory(notifier);
        factory.Clock.Reset();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var target = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var other = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await factory.GrantPermissionsAsync(
            admin.UserKey,
            [UAuthActions.Credentials.CompleteResetAdmin], TestContext.Current.CancellationToken);

        // B için gerçekten geçerli bir reset token'ı üret.
        using var anonymousClient = CreateClient(factory);

        var begin = await BeginResetAsync(anonymousClient, "/auth/me/credentials/reset/begin", other.Identifier);

        begin.StatusCode.Should().Be(HttpStatusCode.OK);

        var token = notifier.Notifications
            .Single(x => x.UserKey == other.UserKey)
            .Token;

        using var adminClient = CreateClient(factory);
        await AuthenticateAsync(adminClient, admin);

        var newPassword = $"Changed-{Guid.NewGuid():N}!";

        var response = await CompleteResetAsync(
            adminClient,
            $"/auth/admin/users/{target.UserKey.Value}/credentials/reset/complete",
            other.Identifier,
            token,
            newPassword);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        await AssertPasswordAsync(factory, other, other.Secret);
        await AssertPasswordRejectedAsync(factory, other, newPassword);
    }

    [Fact]
    public async Task AdminCompleteReset_ValidTarget_ShouldChangePassword()
    {
        var notifier = new TestResetNotifier();

        using var factory = CreateFactory(notifier);
        factory.Clock.Reset();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var target = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await factory.GrantPermissionsAsync(
            admin.UserKey,
            [
                UAuthActions.Credentials.BeginResetAdmin,
            UAuthActions.Credentials.CompleteResetAdmin
            ], TestContext.Current.CancellationToken);

        using var client = CreateClient(factory);
        await AuthenticateAsync(client, admin);

        var url = $"/auth/admin/users/{target.UserKey.Value}/credentials/reset";

        var begin = await BeginResetAsync(
            client,
            $"{url}/begin",
            target.Identifier);

        begin.StatusCode.Should().Be(HttpStatusCode.OK);

        var beginResult = await begin.Content
            .ReadFromJsonAsync<CredentialBeginResetResult>(cancellationToken: TestContext.Current.CancellationToken);

        beginResult.Should().NotBeNull();

        var token = notifier.Notifications
            .Single(x => x.UserKey == target.UserKey)
            .Token;

        var newPassword = $"Changed-{Guid.NewGuid():N}!";

        var complete = await CompleteResetAsync(
            client,
            $"{url}/complete",
            target.Identifier,
            token,
            newPassword);

        complete.StatusCode.Should().Be(HttpStatusCode.OK);

        var completeResult = await complete.Content
            .ReadFromJsonAsync<CredentialActionResult>(cancellationToken: TestContext.Current.CancellationToken);

        completeResult.Should().NotBeNull();
        completeResult!.IsSuccess.Should().BeTrue();

        await AssertPasswordAsync(factory, target, newPassword);
        await AssertPasswordRejectedAsync(factory, target, target.Secret);
    }

    [Fact]
    public async Task AnonymousCompleteReset_ReusedToken_ShouldReject()
    {
        var notifier = new TestResetNotifier();

        using var factory = CreateFactory(notifier);
        factory.Clock.Reset();

        var user = await factory.CreateLoginUserAsync(
            ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(factory);

        var begin = await BeginResetAsync(
            client,
            "/auth/me/credentials/reset/begin",
            user.Identifier);

        begin.StatusCode.Should().Be(HttpStatusCode.OK);

        var token = notifier.Notifications.Single().Token;
        var newPassword = $"Changed-{Guid.NewGuid():N}!";
        var replayPassword = $"Replay-{Guid.NewGuid():N}!";

        var first = await CompleteResetAsync(
            client,
            "/auth/me/credentials/reset/complete",
            user.Identifier,
            token,
            newPassword);

        first.StatusCode.Should().Be(HttpStatusCode.OK);

        var firstResult = await first.Content
            .ReadFromJsonAsync<CredentialActionResult>(
                cancellationToken: TestContext.Current.CancellationToken);

        firstResult.Should().NotBeNull();
        firstResult!.IsSuccess.Should().BeTrue();

        var replay = await CompleteResetAsync(
            client,
            "/auth/me/credentials/reset/complete",
            user.Identifier,
            token,
            replayPassword);

        await AssertResetFailureAsync(replay);

        await AssertPasswordAsync(factory, user, newPassword);
        await AssertPasswordRejectedAsync(factory, user, replayPassword);
        await AssertPasswordRejectedAsync(factory, user, user.Secret);
    }

    [Fact]
    public async Task AdminBeginReset_WithoutPermission_ShouldNotNotify()
    {
        var notifier = new TestResetNotifier();

        using var factory = CreateFactory(notifier);
        factory.Clock.Reset();

        var actor = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var target = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(factory);
        await AuthenticateAsync(client, actor);

        var response = await BeginResetAsync(
            client,
            $"/auth/admin/users/{target.UserKey.Value}/credentials/reset/begin",
            target.Identifier);

        response.IsSuccessStatusCode.Should().BeFalse();
        notifier.Notifications.Should().BeEmpty();
    }

    [Fact]
    public async Task AdminBeginReset_Unauthenticated_ShouldReject()
    {
        var notifier = new TestResetNotifier();

        using var factory = CreateFactory(notifier);
        factory.Clock.Reset();

        var target = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(factory);

        var response = await BeginResetAsync(
            client,
            $"/auth/admin/users/{target.UserKey.Value}/credentials/reset/begin",
            target.Identifier);

        response.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        notifier.Notifications.Should().BeEmpty();
    }


    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnonymousCompleteReset_InvalidProof_ShouldNotRevealIdentifierExistence(
    bool hasActiveReset)
    {
        var notifier = new TestResetNotifier();

        using var factory = CreateFactory(notifier);
        factory.Clock.Reset();

        var existingUser = await factory.CreateLoginUserAsync(
            ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(factory);

        if (hasActiveReset)
        {
            var begin = await BeginResetAsync(
                client,
                "/auth/me/credentials/reset/begin",
                existingUser.Identifier);

            begin.StatusCode.Should().Be(HttpStatusCode.OK);
            notifier.Notifications.Should().ContainSingle();
        }

        var unknownIdentifier = $"unknown-{Guid.NewGuid():N}";

        const string invalidToken = "invalid-reset-proof";
        const string newPassword = "New-Password-123!";

        var existingResponse = await CompleteResetAsync(
            client,
            "/auth/me/credentials/reset/complete",
            existingUser.Identifier,
            invalidToken,
            newPassword);

        var unknownResponse = await CompleteResetAsync(
            client,
            "/auth/me/credentials/reset/complete",
            unknownIdentifier,
            invalidToken,
            newPassword);

        await AssertEquivalentResetFailuresAsync(
            existingResponse,
            unknownResponse);

        await AssertPasswordAsync(
            factory,
            existingUser,
            existingUser.Secret);

        await AssertPasswordRejectedAsync(
            factory,
            existingUser,
            newPassword);
    }

    [Fact]
    public async Task AnonymousRecovery_DefaultPolicy_RevokesAllExistingChains()
    {
        var notifier = new TestResetNotifier();

        using var factory = CreateFactory(notifier);
        factory.Clock.Reset();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        // Two independent clients with different X-UDID values.
        using var firstClient = CreateClient(factory);
        using var secondClient = CreateClient(factory);

        await AuthenticateAsync(firstClient, user);
        await AuthenticateAsync(secondClient, user);

        // Verify both chains exist and are active before recovery.
        using (var scope = factory.Services.CreateScope())
        {
            var sessionFactory = scope.ServiceProvider
                .GetRequiredService<ISessionStoreFactory>();

            var store = sessionFactory.Create(TenantKeys.Single);

            var chains = await store.GetChainsByUserAsync(user.UserKey, ct: TestContext.Current.CancellationToken);

            chains.Should().HaveCount(2);
            chains.Should().OnlyContain(c => !c.IsRevoked);
        }

        // Recovery must not rely on either authenticated client.
        using var recoveryClient = CreateClient(factory);

        var begin = await BeginResetAsync(
            recoveryClient,
            "/auth/me/credentials/reset/begin",
            user.Identifier);

        begin.StatusCode.Should().Be(HttpStatusCode.OK);

        var token = notifier.Notifications
            .Single(x => x.UserKey == user.UserKey)
            .Token;

        var newPassword = $"Recovered-{Guid.NewGuid():N}!";

        var complete = await CompleteResetAsync(
            recoveryClient,
            "/auth/me/credentials/reset/complete",
            user.Identifier,
            token,
            newPassword);

        complete.StatusCode.Should().Be(HttpStatusCode.OK);

        // Recovery must actually change the password.
        await AssertPasswordAsync(factory, user, newPassword);
        await AssertPasswordRejectedAsync(factory, user, user.Secret);

        // Both previously active chains must now be revoked.
        using (var scope = factory.Services.CreateScope())
        {
            var sessionFactory = scope.ServiceProvider
                .GetRequiredService<ISessionStoreFactory>();

            var store = sessionFactory.Create(TenantKeys.Single);

            var chains = await store.GetChainsByUserAsync(user.UserKey, ct: TestContext.Current.CancellationToken);

            chains.Should().HaveCount(2);
            chains.Should().OnlyContain(c => c.IsRevoked);
        }
    }

    [Theory]
    [InlineData(CredentialSessionBehavior.PreserveAll, false)]
    [InlineData(CredentialSessionBehavior.RevokeAll, true)]
    public async Task Recovery_ShouldRespectConfiguredSessionPolicy(CredentialSessionBehavior behavior, bool shouldRevoke)
    {
        var notifier = new TestResetNotifier();

        using var factory = AuthServerFactory.Create(
            options =>
            {
                options.CredentialSessionPolicy.OnRecovery = behavior;
            },
            services =>
            {
                services.RemoveAll<ICredentialResetNotifier>();
                services.AddSingleton<ICredentialResetNotifier>(notifier);
            });

        factory.Clock.Reset();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var firstClient = CreateClient(factory);
        using var secondClient = CreateClient(factory);

        await AuthenticateAsync(firstClient, user);
        await AuthenticateAsync(secondClient, user);

        var before = await GetChainsAsync(factory, user.UserKey);

        before.Should().HaveCount(2);
        before.Should().OnlyContain(c => !c.IsRevoked);

        using var recoveryClient = CreateClient(factory);

        var begin = await BeginResetAsync(
            recoveryClient,
            "/auth/me/credentials/reset/begin",
            user.Identifier);

        begin.StatusCode.Should().Be(HttpStatusCode.OK);

        var token = notifier.Notifications
            .Single(x => x.UserKey == user.UserKey)
            .Token;

        var newPassword = $"Recovered-{Guid.NewGuid():N}!";

        var complete = await CompleteResetAsync(
            recoveryClient,
            "/auth/me/credentials/reset/complete",
            user.Identifier,
            token,
            newPassword);

        complete.StatusCode.Should().Be(HttpStatusCode.OK);

        await AssertPasswordAsync(factory, user, newPassword);
        await AssertPasswordRejectedAsync(factory, user, user.Secret);

        var after = await GetChainsAsync(factory, user.UserKey);

        after.Should().HaveCount(2);

        foreach (var chain in after)
        {
            chain.IsRevoked.Should().Be(
                shouldRevoke,
                $"OnRecovery = {behavior} must be respected");
        }
    }

    [Fact]
    public async Task Recovery_RevokeAll_ShouldNotAffectOtherUsers()
    {
        var notifier = new TestResetNotifier();

        using var factory = CreateFactory(notifier);
        factory.Clock.Reset();

        var target = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var other = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var targetClient = CreateClient(factory);
        using var otherClient = CreateClient(factory);

        await AuthenticateAsync(targetClient, target);
        await AuthenticateAsync(otherClient, other);

        var targetBefore = await GetChainsAsync(factory, target.UserKey);
        var otherBefore = await GetChainsAsync(factory, other.UserKey);

        targetBefore.Should().ContainSingle(c => !c.IsRevoked);
        otherBefore.Should().ContainSingle(c => !c.IsRevoked);

        using var recoveryClient = CreateClient(factory);

        var begin = await BeginResetAsync(
            recoveryClient,
            "/auth/me/credentials/reset/begin",
            target.Identifier);

        begin.StatusCode.Should().Be(HttpStatusCode.OK);

        var token = notifier.Notifications
            .Single(x => x.UserKey == target.UserKey)
            .Token;

        var complete = await CompleteResetAsync(
            recoveryClient,
            "/auth/me/credentials/reset/complete",
            target.Identifier,
            token,
            $"Recovered-{Guid.NewGuid():N}!");

        complete.StatusCode.Should().Be(HttpStatusCode.OK);

        var targetAfter = await GetChainsAsync(factory, target.UserKey);
        var otherAfter = await GetChainsAsync(factory, other.UserKey);

        targetAfter.Should().ContainSingle(c => c.IsRevoked);
        otherAfter.Should().ContainSingle(c => !c.IsRevoked);
    }

    [Fact]
    public async Task Recovery_InvalidToken_ShouldNotRevokeExistingChains()
    {
        var notifier = new TestResetNotifier();

        using var factory = CreateFactory(notifier);
        factory.Clock.Reset();

        var user = await factory.CreateLoginUserAsync(
            ct: TestContext.Current.CancellationToken);

        using var authenticatedClient = CreateClient(factory);
        await AuthenticateAsync(authenticatedClient, user);

        var before = await GetChainsAsync(factory, user.UserKey);
        var originalChain = before.Should().ContainSingle().Subject;

        originalChain.IsRevoked.Should().BeFalse();

        using var recoveryClient = CreateClient(factory);

        var begin = await BeginResetAsync(
            recoveryClient,
            "/auth/me/credentials/reset/begin",
            user.Identifier);

        begin.StatusCode.Should().Be(HttpStatusCode.OK);

        var newPassword = $"Changed-{Guid.NewGuid():N}!";

        var complete = await CompleteResetAsync(
            recoveryClient,
            "/auth/me/credentials/reset/complete",
            user.Identifier,
            "invalid-token",
            newPassword);

        await AssertResetFailureAsync(complete);

        var chains = await GetChainsAsync(factory, user.UserKey);

        var remainingChain = chains.Should().ContainSingle().Subject;

        remainingChain.ChainId.Should().Be(originalChain.ChainId);
        remainingChain.IsRevoked.Should().BeFalse();

        await AssertPasswordAsync(factory, user, user.Secret);
        await AssertPasswordRejectedAsync(factory, user, newPassword);
    }

    [Theory]
    [InlineData(CredentialSessionBehavior.PreserveAll, false, false)]
    [InlineData(CredentialSessionBehavior.PreserveCurrent, false, true)]
    [InlineData(CredentialSessionBehavior.RevokeAll, true, true)]
    public async Task SelfChange_ShouldRespectConfiguredSessionPolicy(CredentialSessionBehavior behavior, bool revokeCurrent, bool revokeOther)
    {
        using var factory = AuthServerFactory.Create(options =>
        {
            options.CredentialSessionPolicy.OnSelfChange = behavior;
        });

        factory.Clock.Reset();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var currentClient = CreateClient(factory);
        using var otherClient = CreateClient(factory);

        await AuthenticateAsync(currentClient, user);

        var firstChains = await GetChainsAsync(factory, user.UserKey);
        var currentChain = firstChains.Should().ContainSingle().Subject;

        await AuthenticateAsync(otherClient, user);

        var before = await GetChainsAsync(factory, user.UserKey);
        before.Should().HaveCount(2);

        var otherChain = before.Single(
            c => c.ChainId != currentChain.ChainId);

        before.Should().OnlyContain(c => !c.IsRevoked);

        var newPassword = $"Changed-{Guid.NewGuid():N}!";

        var response = await CsrfTestClient.PostJsonAsync(currentClient,
            "/auth/me/credentials/change",
            new ChangeCredentialRequest
            {
                CurrentSecret = user.Secret,
                NewSecret = newPassword
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        await AssertPasswordAsync(factory, user, newPassword);
        await AssertPasswordRejectedAsync(factory, user, user.Secret);

        var after = await GetChainsAsync(factory, user.UserKey);

        after.Single(c => c.ChainId == currentChain.ChainId)
            .IsRevoked.Should().Be(revokeCurrent);

        after.Single(c => c.ChainId == otherChain.ChainId)
            .IsRevoked.Should().Be(revokeOther);
    }

    [Theory]
    [InlineData(CredentialSessionBehavior.PreserveAll, false)]
    [InlineData(CredentialSessionBehavior.RevokeAll, true)]
    public async Task AdminChange_ShouldRespectConfiguredSessionPolicy(CredentialSessionBehavior behavior, bool shouldRevoke)
    {
        using var factory = AuthServerFactory.Create(options =>
        {
            options.CredentialSessionPolicy.OnAdminChange = behavior;
        });

        factory.Clock.Reset();

        var admin = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var target = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await factory.GrantPermissionsAsync(
            admin.UserKey,
            [UAuthActions.Credentials.ChangeAdmin], TestContext.Current.CancellationToken);

        using var adminClient = CreateClient(factory);
        using var targetClient1 = CreateClient(factory);
        using var targetClient2 = CreateClient(factory);

        await AuthenticateAsync(adminClient, admin);
        await AuthenticateAsync(targetClient1, target);
        await AuthenticateAsync(targetClient2, target);

        var before = await GetChainsAsync(factory, target.UserKey);
        before.Should().HaveCount(2);
        before.Should().OnlyContain(c => !c.IsRevoked);

        var newPassword = $"AdminChanged-{Guid.NewGuid():N}!";

        var response = await CsrfTestClient.PostJsonAsync(
            adminClient,
            $"/auth/admin/users/{target.UserKey.Value}/credentials/change",
            new ChangeCredentialRequest
            {
                NewSecret = newPassword
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        await AssertPasswordAsync(factory, target, newPassword);
        await AssertPasswordRejectedAsync(factory, target, target.Secret);

        var after = await GetChainsAsync(factory, target.UserKey);

        after.Should().HaveCount(2);
        after.Should().OnlyContain(c => c.IsRevoked == shouldRevoke);

        var adminChains = await GetChainsAsync(factory, admin.UserKey);
        adminChains.Should().ContainSingle(c => !c.IsRevoked);
    }

    [Fact]
    public async Task AnonymousBeginReset_AlreadyActive_ShouldNotRevealResetState()
    {
        var notifier = new TestResetNotifier();

        using var factory = CreateFactory(notifier);
        factory.Clock.Reset();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(factory);

        var first = await BeginResetAsync(
            client,
            "/auth/me/credentials/reset/begin",
            user.Identifier);

        first.StatusCode.Should().Be(HttpStatusCode.OK);

        var notificationCount = notifier.Notifications.Count;

        var active = await BeginResetAsync(
            client,
            "/auth/me/credentials/reset/begin",
            user.Identifier);

        var unknown = await BeginResetAsync(
            client,
            "/auth/me/credentials/reset/begin",
            $"unknown-{Guid.NewGuid():N}");

        active.StatusCode.Should().Be(unknown.StatusCode);

        (await active.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))
            .Should().Be(await unknown.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

        notifier.Notifications.Should().HaveCount(notificationCount);
    }

    [Fact]
    public async Task AnonymousCompleteReset_ExpiredToken_ShouldNotRevealResetState()
    {
        var notifier = new TestResetNotifier();

        using var factory = CreateFactory(notifier);
        factory.Clock.Reset();

        var user = await factory.CreateLoginUserAsync(
            ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(factory);

        var begin = await BeginResetAsync(
            client,
            "/auth/me/credentials/reset/begin",
            user.Identifier);

        begin.StatusCode.Should().Be(HttpStatusCode.OK);

        var notification = notifier.Notifications.Single();

        factory.Clock.Advance(
            notification.ExpiresAt - factory.Clock.UtcNow
            + TimeSpan.FromSeconds(1));

        const string newPassword = "Changed-Password-123!";

        var expired = await CompleteResetAsync(
            client,
            "/auth/me/credentials/reset/complete",
            user.Identifier,
            notification.Token,
            newPassword);

        var unknown = await CompleteResetAsync(
            client,
            "/auth/me/credentials/reset/complete",
            $"unknown-{Guid.NewGuid():N}",
            notification.Token,
            newPassword);

        await AssertEquivalentResetFailuresAsync(expired, unknown);

        await AssertPasswordAsync(factory, user, user.Secret);
        await AssertPasswordRejectedAsync(factory, user, newPassword);
    }

    [Fact]
    public async Task AnonymousCompleteReset_ShouldExposePasswordPolicyFailureOnlyAfterValidProof()
    {
        var notifier = new TestResetNotifier();

        using var factory = CreateFactory(notifier);
        factory.Clock.Reset();

        var user = await factory.CreateLoginUserAsync(
            ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(factory);

        var begin = await BeginResetAsync(
            client,
            "/auth/me/credentials/reset/begin",
            user.Identifier);

        begin.StatusCode.Should().Be(HttpStatusCode.OK);

        var token = notifier.Notifications.Single().Token;

        // A valid proof allows password policy feedback.
        var samePassword = await CompleteResetAsync(
            client,
            "/auth/me/credentials/reset/complete",
            user.Identifier,
            token,
            user.Secret);

        await AssertResetFailureAsync(
            samePassword,
            "password_reused");

        // An invalid proof must not expose password policy feedback,
        // even when the submitted password matches the current one.
        var invalidProof = await CompleteResetAsync(
            client,
            "/auth/me/credentials/reset/complete",
            user.Identifier,
            "invalid-reset-proof",
            user.Secret);

        var unknown = await CompleteResetAsync(
            client,
            "/auth/me/credentials/reset/complete",
            $"unknown-{Guid.NewGuid():N}",
            token,
            user.Secret);

        await AssertEquivalentResetFailuresAsync(
            invalidProof,
            unknown);

        // Neither failure may change the credential.
        await AssertPasswordAsync(factory, user, user.Secret);

        // A password policy failure must not consume the valid proof.
        var newPassword = $"Changed-{Guid.NewGuid():N}!";

        var retry = await CompleteResetAsync(
            client,
            "/auth/me/credentials/reset/complete",
            user.Identifier,
            token,
            newPassword);

        retry.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await retry.Content
            .ReadFromJsonAsync<CredentialActionResult>(
                cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.IsSuccess.Should().BeTrue();

        await AssertPasswordAsync(factory, user, newPassword);
        await AssertPasswordRejectedAsync(factory, user, user.Secret);
    }

    [Fact]
    public async Task AnonymousBeginReset_InvalidCodeType_ShouldRejectConsistently()
    {
        var notifier = new TestResetNotifier();

        using var factory = CreateFactory(notifier);
        factory.Clock.Reset();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(factory);

        async Task<HttpResponseMessage> SendAsync(string identifier)
        {
            return await client.PostAsJsonAsync(
                "/auth/me/credentials/reset/begin",
                new BeginResetCredentialRequest
                {
                    Identifier = identifier,
                    CredentialType = CredentialType.Password,
                    ResetCodeType = (ResetCodeType)999
                });
        }

        var existing = await SendAsync(user.Identifier);

        var unknown = await SendAsync(
            $"unknown-{Guid.NewGuid():N}");

        existing.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        unknown.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        using var existingJson = JsonDocument.Parse(await existing.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        using var unknownJson = JsonDocument.Parse(await unknown.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

        existingJson.RootElement.GetProperty("status").GetInt32()
            .Should().Be(unknownJson.RootElement.GetProperty("status").GetInt32());

        existingJson.RootElement.GetProperty("title").GetString()
            .Should().Be(unknownJson.RootElement.GetProperty("title").GetString());

        existingJson.RootElement.GetProperty("type").GetString()
            .Should().Be(unknownJson.RootElement.GetProperty("type").GetString());

        notifier.Notifications.Should().BeEmpty();
    }



    private static HttpClient CreateClient(AuthServerFactory factory)
        => factory.CreateManualCookieClient(
            deviceId: $"credential-integration-{Guid.NewGuid():N}",
            origin: AuthServerFactory.SampleClientOrigin);

    private sealed class TestResetNotifier : ICredentialResetNotifier
    {
        private readonly ConcurrentQueue<CredentialResetNotification>
            _notifications = new();

        public IReadOnlyList<CredentialResetNotification> Notifications =>
            _notifications.ToArray();

        public Task NotifyAsync(
            CredentialResetNotification notification,
            CancellationToken ct = default)
        {
            _notifications.Enqueue(notification);
            return Task.CompletedTask;
        }
    }


    private static AuthServerFactory CreateFactory(TestResetNotifier notifier)
    {
        return AuthServerFactory.CreateWithServices(services =>
        {
            services.RemoveAll<ICredentialResetNotifier>();
            services.AddSingleton<ICredentialResetNotifier>(notifier);
        });
    }

    private static Task<HttpResponseMessage> BeginResetAsync(HttpClient client, string url, string identifier)
    {
        return CsrfTestClient.PostJsonAsync(client,
            url,
            new BeginResetCredentialRequest
            {
                Identifier = identifier,
                CredentialType = CredentialType.Password,
                ResetCodeType = ResetCodeType.Token
            });
    }

    private static Task<HttpResponseMessage> CompleteResetAsync(HttpClient client, string url, string identifier, string token, string newPassword)
    {
        return CsrfTestClient.PostJsonAsync(client,
            url,
            new CompleteResetCredentialRequest
            {
                Identifier = identifier,
                CredentialType = CredentialType.Password,
                ResetToken = token,
                NewSecret = newPassword
            });
    }

    private static async Task AuthenticateAsync(HttpClient client, IntegrationTestUser user)
    {
        var response = await CsrfTestClient.PostJsonAsync(
            client,
            "/auth/login",
            new
            {
                identifier = user.Identifier,
                secret = user.Secret
            });

        response.StatusCode.Should().Be(HttpStatusCode.Found);

        response.Headers.TryGetValues("Set-Cookie", out var values).Should().BeTrue();

        var cookie = values!
            .First(x => x.StartsWith(UAuthConstants.Cookies.SessionId, StringComparison.OrdinalIgnoreCase))
            .Split(';', 2)[0];

        client.DefaultRequestHeaders.Add("Cookie", cookie);
    }

    private static async Task<JsonElement> AssertResetFailureAsync(HttpResponseMessage response, string expectedError = "invalid_reset_proof")
    {
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        response.Content.Headers.ContentType.Should().NotBeNull();
        response.Content.Headers.ContentType!.MediaType
            .Should().Be("application/problem+json");

        using var document = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync(
                TestContext.Current.CancellationToken));

        var problem = document.RootElement;

        problem.GetProperty("status").GetInt32()
            .Should().Be(400);

        problem.GetProperty("detail").GetString()
            .Should().Be(expectedError);

        problem.GetProperty("type").GetString()
            .Should().EndWith($"/{expectedError}");

        return problem.Clone();
    }

    private static async Task AssertEquivalentResetFailuresAsync(HttpResponseMessage first ,HttpResponseMessage second)
    {
        var firstProblem = await AssertResetFailureAsync(first);
        var secondProblem = await AssertResetFailureAsync(second);

        // Request-specific diagnostic metadata must not affect
        // the comparison of externally observable error semantics.
        var firstProperties = firstProblem
            .EnumerateObject()
            .Where(p => p.Name != "traceId")
            .ToDictionary(p => p.Name, p => p.Value.GetRawText());

        var secondProperties = secondProblem
            .EnumerateObject()
            .Where(p => p.Name != "traceId")
            .ToDictionary(p => p.Name, p => p.Value.GetRawText());

        firstProperties.Should().BeEquivalentTo(secondProperties);
    }

    private static async Task AssertPasswordAsync(AuthServerFactory factory, IntegrationTestUser user, string expectedPassword)
    {
        var credential = await GetPasswordCredentialAsync(factory, user);

        using var scope = factory.Services.CreateScope();

        var hasher = scope.ServiceProvider
            .GetRequiredService<IUAuthPasswordHasher>();

        hasher.Verify(credential.SecretHash, expectedPassword)
            .Should().BeTrue();
    }

    private static async Task AssertPasswordRejectedAsync(AuthServerFactory factory, IntegrationTestUser user, string password)
    {
        var credential = await GetPasswordCredentialAsync(factory, user);

        using var scope = factory.Services.CreateScope();

        var hasher = scope.ServiceProvider
            .GetRequiredService<IUAuthPasswordHasher>();

        hasher.Verify(credential.SecretHash, password)
            .Should().BeFalse();
    }

    private static async Task<PasswordCredential> GetPasswordCredentialAsync(AuthServerFactory factory, IntegrationTestUser user)
    {
        using var scope = factory.Services.CreateScope();

        var storeFactory = scope.ServiceProvider
            .GetRequiredService<IPasswordCredentialStoreFactory>();

        var store = storeFactory.Create(TenantKeys.Single);

        var credentials = await store.GetByUserAsync(user.UserKey);

        return credentials
            .OfType<PasswordCredential>()
            .Single();
    }

    private static async Task<IReadOnlyList<UAuthSessionChain>> GetChainsAsync(AuthServerFactory factory, UserKey userKey)
    {
        using var scope = factory.Services.CreateScope();

        var sessionFactory = scope.ServiceProvider
            .GetRequiredService<ISessionStoreFactory>();

        var store = sessionFactory.Create(TenantKeys.Single);

        return await store.GetChainsByUserAsync(userKey);
    }
}
