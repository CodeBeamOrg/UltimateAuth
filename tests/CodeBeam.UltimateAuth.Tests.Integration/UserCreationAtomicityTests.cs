using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Tests.Integration.Helpers;
using CodeBeam.UltimateAuth.Tests.Integration.Infrastructure;
using CodeBeam.UltimateAuth.Tests.Infrastructure.DependencyInjection;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Persistence.UserIdentifiers;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.Reference;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace CodeBeam.UltimateAuth.Tests.Integration;

public sealed class UserCreationAtomicityTests
{
    [Fact]
    public async Task CreateUser_WhenPersistenceFails_ShouldRollbackAllUserState()
    {
        var fault = new UserIdentifierStoreFaultState();

        var observed = new List<AccountCreatedContext>();
        using var factory = AuthServerFactory.Create(options =>
        {
            options.Events.On<AccountCreatedContext>(context =>
            {
                observed.Add(context);
                return Task.CompletedTask;
            });
        }, services => services.AddUserIdentifierFaultInjection(fault));

        // Force host initialization before accessing stores.
        _ = factory.Services;
        observed.Clear();

        fault.Enable(failOnAddAttempt: 2);

        using var scope = factory.Services.CreateScope();

        var service = scope.ServiceProvider.GetRequiredService<IUserApplicationService>();

        var lifecycleFactory =
            scope.ServiceProvider
                .GetRequiredService<IUserLifecycleStoreFactory>();

        var profileFactory =
            scope.ServiceProvider
                .GetRequiredService<IUserProfileStoreFactory>();

        var identifierFactory =
            scope.ServiceProvider
                .GetRequiredService<IUserIdentifierStoreFactory>();

        var username =
            $"atomic-{Guid.NewGuid():N}";

        var email =
            $"atomic-{Guid.NewGuid():N}@example.com";

        var context = TestAccessContext.ForUserCreation(TestUsers.Admin, UAuthActions.Users.CreateAdmin);

        var request = new CreateUserRequest
        {
            UserName = username,
            Email = email,

            FirstName = "Atomic",
            LastName = "Failure"
        };

        //
        // Current implementation is expected to throw when
        // the second identifier is persisted.
        //
        var exception = await Assert.ThrowsAsync<InvalidOperationException>(
            () => service.CreateUserAsync(
                context,
                request, TestContext.Current.CancellationToken));

        exception.Message.Should()
            .Be("simulated_identifier_store_failure");

        //
        // Verify that the intended failure actually happened
        // at the expected persistence point.
        //
        fault.AddAttempts.Should().Be(2);

        fault.LastAttemptedType
            .Should().Be(UserIdentifierType.Email);

        fault.LastAttemptedUserKey
            .Should().NotBeNull();

        var userKey =
            fault.LastAttemptedUserKey!.Value;

        var tenant =
            context.ResourceTenant;

        //
        // ATOMICITY CONTRACT
        var lifecycleStore = lifecycleFactory.Create(tenant);

        var profileStore = profileFactory.Create(tenant);

        var identifierStore = identifierFactory.Create(tenant);

        var lifecycle = await lifecycleStore.GetAsync(new UserLifecycleKey(tenant, userKey), TestContext.Current.CancellationToken);

        var profiles = await profileStore.GetAllProfilesByUserAsync(userKey, TestContext.Current.CancellationToken);

        var identifiers = await identifierStore.GetByUserAsync(userKey, TestContext.Current.CancellationToken);

        lifecycle.Should().BeNull("failed user creation must not leave a lifecycle aggregate");

        identifiers.Should().BeEmpty("failed user creation must not leave identifiers");

        profiles.Should().BeEmpty("failed user creation must not leave user profiles");
        Assert.Empty(observed);
    }

    [Fact]
    public async Task Account_creation_observation_survives_enclosing_rollback()
    {
        var observed = new List<AccountCreatedContext>();
        using var factory = AuthServerFactory.Create(options =>
        {
            options.Events.On<AccountCreatedContext>(context =>
            {
                observed.Add(context);
                return Task.CompletedTask;
            });
        }, _ => { });
        using var scope = factory.Services.CreateScope();
        observed.Clear();
        var sp = scope.ServiceProvider;
        var accounts = sp.GetRequiredService<IUserApplicationService>();
        var atomic = sp.GetRequiredService<IUAuthAtomicExecutor>();
        var ct = TestContext.Current.CancellationToken;
        var access = TestAccessContext.ForUserCreation(TestUsers.Admin, UAuthActions.Users.CreateAdmin);
        var rollback = new InvalidOperationException("test enclosing rollback");
        UserKey subject = default;

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => atomic.ExecuteAsync(async innerCt =>
        {
            var created = await accounts.CreateUserAsync(access,
                new CreateUserRequest { UserName = $"rollback-{Guid.NewGuid():N}" }, innerCt);
            Assert.True(created.IsSuccess);
            subject = UserKey.Parse(created.UserKey!);
            Assert.Equal(subject, Assert.Single(observed).SubjectUserKey);
            throw rollback;
        }, ct));

        Assert.Same(rollback, error);
        Assert.Equal(subject, Assert.Single(observed).SubjectUserKey);
        var store = sp.GetRequiredService<IUserLifecycleStoreFactory>().Create(access.ResourceTenant);
        Assert.Null(await store.GetAsync(new UserLifecycleKey(access.ResourceTenant, subject), ct));
    }

    [Fact]
    public async Task Retried_atomic_creation_publishes_only_the_accepted_attempt()
    {
        var observed = new List<AccountCreatedContext>();
        var armed = 0;
        using var factory = AuthServerFactory.Create(options =>
        {
            options.Events.On<AccountCreatedContext>(occurrence =>
            {
                observed.Add(occurrence);
                return Task.CompletedTask;
            });
        }, services =>
        {
            var original = services.Last(x => x.ServiceType == typeof(IUAuthAtomicExecutor));
            services.RemoveAll<IUAuthAtomicExecutor>();
            services.Add(new ServiceDescriptor(typeof(IUAuthAtomicExecutor), sp =>
            {
                var inner = original.ImplementationInstance ?? original.ImplementationFactory?.Invoke(sp)
                    ?? ActivatorUtilities.CreateInstance(sp, original.ImplementationType!);
                return new RetryOnceExecutor((IUAuthAtomicExecutor)inner,
                    () => Interlocked.Exchange(ref armed, 0) == 1);
            }, original.Lifetime));
        });
        using var scope = factory.Services.CreateScope();
        observed.Clear();
        var sp = scope.ServiceProvider;
        var accounts = sp.GetRequiredService<IUserApplicationService>();
        var executor = Assert.IsType<RetryOnceExecutor>(sp.GetRequiredService<IUAuthAtomicExecutor>());
        var ct = TestContext.Current.CancellationToken;
        var access = TestAccessContext.ForUserCreation(TestUsers.Admin, UAuthActions.Users.CreateAdmin);
        Volatile.Write(ref armed, 1);

        var result = await accounts.CreateUserAsync(access,
            new CreateUserRequest { UserName = $"retry-{Guid.NewGuid():N}" }, ct);

        Assert.True(result.IsSuccess);
        var abandoned = Assert.IsType<ValueTuple<UserCreateResult, UserKey?>>(executor.AbandonedResult);
        var abandonedKey = UserKey.Parse(abandoned.Item1.UserKey!);
        var acceptedKey = UserKey.Parse(result.UserKey!);
        Assert.NotEqual(abandonedKey, acceptedKey);
        Assert.Equal(acceptedKey, Assert.Single(observed).SubjectUserKey);
        var store = sp.GetRequiredService<IUserLifecycleStoreFactory>().Create(access.ResourceTenant);
        Assert.Null(await store.GetAsync(new UserLifecycleKey(access.ResourceTenant, abandonedKey), ct));
        Assert.NotNull(await store.GetAsync(new UserLifecycleKey(access.ResourceTenant, acceptedKey), ct));
    }

    private sealed class RetryOnceExecutor(IUAuthAtomicExecutor inner, Func<bool> takeRetry) : IUAuthAtomicExecutor
    {
        public object? AbandonedResult { get; private set; }

        public Task ExecuteAsync(Func<CancellationToken, Task> operation, CancellationToken ct = default)
            => inner.ExecuteAsync(operation, ct);

        public async Task<TResult> ExecuteAsync<TResult>(Func<CancellationToken, Task<TResult>> operation, CancellationToken ct = default)
        {
            if (takeRetry())
            {
                var retry = new InvalidOperationException("test provider retry");
                try
                {
                    await inner.ExecuteAsync(async innerCt =>
                    {
                        AbandonedResult = await operation(innerCt);
                        throw retry;
                    }, ct);
                }
                catch (InvalidOperationException error) when (ReferenceEquals(error, retry))
                {
                    // The original executor rolled back this attempt.
                }
            }

            return await inner.ExecuteAsync(operation, ct);
        }

        public Task ExecuteAsync(Func<CancellationToken, Task> operation, UAuthAtomicRequirement requirement, CancellationToken ct = default)
            => inner.ExecuteAsync(operation, requirement, ct);

        public Task<TResult> ExecuteAsync<TResult>(Func<CancellationToken, Task<TResult>> operation, UAuthAtomicRequirement requirement, CancellationToken ct = default)
            => inner.ExecuteAsync(operation, requirement, ct);
    }
}
