using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Tests.Infrastructure.DependencyInjection;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Persistence.UserIdentifiers;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.Reference;
using Microsoft.Extensions.DependencyInjection;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Integration.SharedInfrastructure;

public sealed class UserIdentifierFaultInjectionTests
{
    [Fact]
    public async Task SecondAddFailsBeforeDelegationAndOtherOperationsAreForwarded()
    {
        var ct = TestContext.Current.CancellationToken;
        var state = new UserIdentifierStoreFaultState();
        var inner = new Mock<IUserIdentifierStore>(MockBehavior.Strict);
        var user = UserKey.New();
        var username = Identifier(user, UserIdentifierType.Username, "alice");
        var email = Identifier(user, UserIdentifierType.Email, "alice@example.test");
        inner.Setup(x => x.AddAsync(username, ct)).Returns(Task.CompletedTask);
        inner.Setup(x => x.GetByIdAsync(email.Id, ct)).ReturnsAsync(email);
        await using var provider = CreateProvider(inner.Object, state);
        var store = provider.GetRequiredService<IUserIdentifierStoreFactory>().Create(TenantKeys.Single);

        state.Enable(failOnAddAttempt: 2);
        await store.AddAsync(username, ct);
        Assert.Same(email, await store.GetByIdAsync(email.Id, ct));

        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() => store.AddAsync(email, ct));
        Assert.Equal("simulated_identifier_store_failure", failure.Message);
        Assert.Equal(2, state.AddAttempts);
        Assert.Equal(UserIdentifierType.Email, state.LastAttemptedType);
        Assert.Equal(user, state.LastAttemptedUserKey);
        inner.Verify(x => x.AddAsync(email, ct), Times.Never);

        inner.Setup(x => x.AddAsync(email, ct)).Returns(Task.CompletedTask);
        await store.AddAsync(email, ct);
        Assert.Equal(3, state.AddAttempts);
        inner.Verify(x => x.AddAsync(username, ct), Times.Once);
        inner.Verify(x => x.AddAsync(email, ct), Times.Once);
    }

    [Fact]
    public async Task IndependentStatesCanBeRearmedAndForwardCancellation()
    {
        var ct = TestContext.Current.CancellationToken;
        var canceled = new CancellationToken(canceled: true);
        var state = new UserIdentifierStoreFaultState();
        var independent = new UserIdentifierStoreFaultState();
        var inner = new Mock<IUserIdentifierStore>(MockBehavior.Strict);
        var identifier = Identifier(UserKey.New(), UserIdentifierType.Username, "alice");
        inner.Setup(x => x.AddAsync(identifier, ct)).Returns(Task.CompletedTask);
        inner.Setup(x => x.AddAsync(identifier, canceled)).Returns(Task.FromCanceled(canceled));
        await using var firstProvider = CreateProvider(inner.Object, state);
        await using var secondProvider = CreateProvider(inner.Object, independent);
        var first = firstProvider.GetRequiredService<IUserIdentifierStoreFactory>().Create(TenantKeys.Single);
        var second = secondProvider.GetRequiredService<IUserIdentifierStoreFactory>().Create(TenantKeys.Single);

        Assert.Throws<ArgumentOutOfRangeException>(() => state.Enable(0));
        state.Enable(1);
        await Assert.ThrowsAsync<InvalidOperationException>(() => first.AddAsync(identifier, ct));
        await second.AddAsync(identifier, ct);
        Assert.Equal(1, state.AddAttempts);
        Assert.Equal(0, independent.AddAttempts);
        Assert.Null(independent.LastAttemptedUserKey);

        state.Enable(2);
        Assert.Equal(0, state.AddAttempts);
        Assert.Null(state.LastAttemptedType);
        Assert.Null(state.LastAttemptedUserKey);

        var failure = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.AddAsync(identifier, canceled));
        Assert.Equal(canceled, failure.CancellationToken);
        Assert.Equal(1, state.AddAttempts);
        inner.Verify(x => x.AddAsync(identifier, canceled), Times.Once);

        state.Disable();
        await first.AddAsync(identifier, ct);
        Assert.Equal(1, state.AddAttempts);
    }

    private static ServiceProvider CreateProvider(IUserIdentifierStore store, UserIdentifierStoreFaultState state)
    {
        var factory = new Mock<IUserIdentifierStoreFactory>(MockBehavior.Strict);
        factory.Setup(x => x.Create(TenantKeys.Single)).Returns(store);
        var services = new ServiceCollection();
        services.AddSingleton(factory.Object);
        services.AddUserIdentifierFaultInjection(state);
        return services.BuildServiceProvider();
    }

    private static UserIdentifier Identifier(UserKey user, UserIdentifierType type, string value)
        => UserIdentifier.Create(null, TenantKeys.Single, user, type, value, value, DateTimeOffset.UnixEpoch);
}
