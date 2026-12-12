using AwesomeAssertions;
using CodeBeam.UltimateAuth.Authorization.Contracts;
using CodeBeam.UltimateAuth.Authorization.InMemory;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.InMemory;
using CodeBeam.UltimateAuth.InMemory.Extensions;
using Microsoft.Extensions.DependencyInjection;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public sealed class InMemoryUserRoleStoreAtomicTests
{
    private static readonly DateTimeOffset Now = new(2026, 9, 21, 12, 0, 0, TimeSpan.Zero);

    private static ServiceProvider CreateProvider()
    {
        var services = new ServiceCollection();

        services.AddUltimateAuthInMemoryInfrastructure();

        return services.BuildServiceProvider();
    }

    [Fact]
    public async Task AssignAsync_WhenAtomicOperationFails_RollsBackAssignment()
    {
        using var provider = CreateProvider();

        var atomic = provider.GetRequiredService<IUAuthAtomicExecutor>();

        var accessor = provider
            .GetRequiredService<InMemoryAtomicContextAccessor>();

        var factory = new InMemoryUserRoleStoreFactory(accessor);
        var store = factory.Create(TenantKey.Single);

        var user = UserKey.New();
        var role = RoleId.New();

        var ct = TestContext.Current.CancellationToken;

        var act = () => atomic.ExecuteAsync(
            async innerCt =>
            {
                await store.AssignAsync(
                    user, role, Now, innerCt);

                var assignments = await store
                    .GetAssignmentsAsync(user, innerCt);

                assignments.Should().ContainSingle();

                throw new InvalidOperationException(
                    "simulated_failure");
            },
            ct);

        await act.Should()
            .ThrowAsync<InvalidOperationException>()
            .WithMessage("simulated_failure");

        var result = await store.GetAssignmentsAsync(user, ct);

        result.Should().BeEmpty();

        accessor.Current.Should().BeNull();
    }

    [Fact]
    public async Task RemoveAsync_WhenAtomicOperationFails_RestoresAssignment()
    {
        using var provider = CreateProvider();

        var atomic = provider.GetRequiredService<IUAuthAtomicExecutor>();

        var accessor = provider
            .GetRequiredService<InMemoryAtomicContextAccessor>();

        var factory = new InMemoryUserRoleStoreFactory(accessor);
        var store = factory.Create(TenantKey.Single);

        var user = UserKey.New();
        var role = RoleId.New();

        var ct = TestContext.Current.CancellationToken;

        await store.AssignAsync(user, role, Now, ct);

        var original = await store.GetAssignmentsAsync(user, ct);

        var act = () => atomic.ExecuteAsync(
            async innerCt =>
            {
                await store.RemoveAsync(user, role, innerCt);

                var assignments = await store
                    .GetAssignmentsAsync(user, innerCt);

                assignments.Should().BeEmpty();

                throw new InvalidOperationException(
                    "simulated_failure");
            },
            ct);

        await act.Should()
            .ThrowAsync<InvalidOperationException>()
            .WithMessage("simulated_failure");

        var result = await store.GetAssignmentsAsync(user, ct);

        result.Should().BeEquivalentTo(original);
    }

    [Fact]
    public async Task RemoveAssignmentsByRoleAsync_WhenAtomicOperationFails_RestoresAllAssignments()
    {
        using var provider = CreateProvider();

        var atomic = provider.GetRequiredService<IUAuthAtomicExecutor>();

        var accessor = provider
            .GetRequiredService<InMemoryAtomicContextAccessor>();

        var factory = new InMemoryUserRoleStoreFactory(accessor);
        var store = factory.Create(TenantKey.Single);

        var userA = UserKey.New();
        var userB = UserKey.New();
        var userC = UserKey.New();

        var targetRole = RoleId.New();
        var unrelatedRole = RoleId.New();

        var ct = TestContext.Current.CancellationToken;

        await store.AssignAsync(
            userA, targetRole, Now.AddDays(-3), ct);

        await store.AssignAsync(
            userA, unrelatedRole, Now.AddDays(-2), ct);

        await store.AssignAsync(
            userB, targetRole, Now.AddDays(-1), ct);

        await store.AssignAsync(
            userC, unrelatedRole, Now, ct);

        var originalA = await store.GetAssignmentsAsync(userA, ct);
        var originalB = await store.GetAssignmentsAsync(userB, ct);
        var originalC = await store.GetAssignmentsAsync(userC, ct);

        var act = () => atomic.ExecuteAsync(
            async innerCt =>
            {
                await store.RemoveAssignmentsByRoleAsync(
                    targetRole, innerCt);

                var count = await store.CountAssignmentsAsync(
                    targetRole, innerCt);

                count.Should().Be(0);

                throw new InvalidOperationException(
                    "simulated_role_purge_failure");
            },
            ct);

        await act.Should()
            .ThrowAsync<InvalidOperationException>()
            .WithMessage("simulated_role_purge_failure");

        (await store.GetAssignmentsAsync(userA, ct))
            .Should().BeEquivalentTo(originalA);

        (await store.GetAssignmentsAsync(userB, ct))
            .Should().BeEquivalentTo(originalB);

        (await store.GetAssignmentsAsync(userC, ct))
            .Should().BeEquivalentTo(originalC);

        (await store.CountAssignmentsAsync(targetRole, ct))
            .Should().Be(2);

        (await store.CountAssignmentsAsync(unrelatedRole, ct))
            .Should().Be(2);
    }

    [Fact]
    public async Task RemoveAssignmentsByUserAsync_WhenAtomicOperationFails_RestoresAllAssignments()
    {
        using var provider = CreateProvider();

        var atomic = provider.GetRequiredService<IUAuthAtomicExecutor>();

        var accessor = provider
            .GetRequiredService<InMemoryAtomicContextAccessor>();

        var factory = new InMemoryUserRoleStoreFactory(accessor);
        var store = factory.Create(TenantKey.Single);

        var target = UserKey.New();
        var unrelatedUser = UserKey.New();

        var roleA = RoleId.New();
        var roleB = RoleId.New();

        var ct = TestContext.Current.CancellationToken;

        await store.AssignAsync(
            target, roleA, Now.AddDays(-2), ct);

        await store.AssignAsync(
            target, roleB, Now.AddDays(-1), ct);

        await store.AssignAsync(
            unrelatedUser, roleA, Now, ct);

        var originalTarget = await store
            .GetAssignmentsAsync(target, ct);

        var originalUnrelated = await store
            .GetAssignmentsAsync(unrelatedUser, ct);

        var act = () => atomic.ExecuteAsync(
            async innerCt =>
            {
                await store.RemoveAssignmentsByUserAsync(
                    target, innerCt);

                (await store.GetAssignmentsAsync(target, innerCt))
                    .Should().BeEmpty();

                throw new InvalidOperationException(
                    "simulated_account_purge_failure");
            },
            ct);

        await act.Should()
            .ThrowAsync<InvalidOperationException>()
            .WithMessage("simulated_account_purge_failure");

        (await store.GetAssignmentsAsync(target, ct))
            .Should().BeEquivalentTo(originalTarget);

        (await store.GetAssignmentsAsync(unrelatedUser, ct))
            .Should().BeEquivalentTo(originalUnrelated);
    }

    [Fact]
    public async Task MultipleMutations_WhenAtomicOperationFails_RollBackInReverseOrder()
    {
        using var provider = CreateProvider();

        var atomic = provider.GetRequiredService<IUAuthAtomicExecutor>();

        var accessor = provider
            .GetRequiredService<InMemoryAtomicContextAccessor>();

        var factory = new InMemoryUserRoleStoreFactory(accessor);
        var store = factory.Create(TenantKey.Single);

        var user = UserKey.New();

        var roleA = RoleId.New();
        var roleB = RoleId.New();
        var roleC = RoleId.New();

        var ct = TestContext.Current.CancellationToken;

        await store.AssignAsync(user, roleA, Now, ct);

        var original = await store.GetAssignmentsAsync(user, ct);

        var act = () => atomic.ExecuteAsync(
            async innerCt =>
            {
                await store.AssignAsync(
                    user, roleB, Now, innerCt);

                await store.RemoveAsync(
                    user, roleA, innerCt);

                await store.RemoveAssignmentsByUserAsync(
                    user, innerCt);

                await store.AssignAsync(
                    user, roleC, Now, innerCt);

                throw new InvalidOperationException(
                    "simulated_failure");
            },
            ct);

        await act.Should()
            .ThrowAsync<InvalidOperationException>()
            .WithMessage("simulated_failure");

        var result = await store.GetAssignmentsAsync(user, ct);

        result.Should().BeEquivalentTo(original);
    }

    [Fact]
    public async Task RemoveAssignmentsByRoleAsync_WhenAtomicOperationSucceeds_CommitsRemoval()
    {
        using var provider = CreateProvider();

        var atomic = provider.GetRequiredService<IUAuthAtomicExecutor>();

        var accessor = provider
            .GetRequiredService<InMemoryAtomicContextAccessor>();

        var factory = new InMemoryUserRoleStoreFactory(accessor);
        var store = factory.Create(TenantKey.Single);

        var userA = UserKey.New();
        var userB = UserKey.New();

        var targetRole = RoleId.New();
        var unrelatedRole = RoleId.New();

        var ct = TestContext.Current.CancellationToken;

        await store.AssignAsync(userA, targetRole, Now, ct);
        await store.AssignAsync(userA, unrelatedRole, Now, ct);
        await store.AssignAsync(userB, targetRole, Now, ct);

        await atomic.ExecuteAsync(
            innerCt => store.RemoveAssignmentsByRoleAsync(
                targetRole, innerCt),
            ct);

        (await store.CountAssignmentsAsync(targetRole, ct))
            .Should().Be(0);

        (await store.CountAssignmentsAsync(unrelatedRole, ct))
            .Should().Be(1);

        (await store.GetAssignmentsAsync(userB, ct))
            .Should().BeEmpty();

        accessor.Current.Should().BeNull();
    }
}
