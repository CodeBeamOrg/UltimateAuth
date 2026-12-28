using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.InMemory;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.InMemory;
using CodeBeam.UltimateAuth.Users.Reference;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class IdentifierConcurrencyTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan SnapshotTimeout = TimeSpan.FromSeconds(10);
    [Fact]
    public async Task Save_should_increment_version()
    {
        var store = CreateStore();
        var now = Now;
        var id = Guid.NewGuid();

        var identifier = UserIdentifier.Create(id, TenantKey.Single, TestUsers.Admin, UserIdentifierType.Email, "a@test.com", "a@test.com", now);
        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        var copy = await store.GetByIdAsync(id, ct: TestContext.Current.CancellationToken);
        var expected = copy!.Version;

        copy.ChangeValue("b@test.com", "b@test.com", now);
        await store.SaveAsync(copy, expected, ct: TestContext.Current.CancellationToken);

        var updated = await store.GetByIdAsync(id, ct: TestContext.Current.CancellationToken);

        Assert.Equal(expected + 1, updated!.Version);
    }

    [Fact]
    public async Task Delete_should_throw_when_version_conflicts()
    {
        var store = CreateStore();
        var now = Now;
        var ct = TestContext.Current.CancellationToken;
        var id = Guid.NewGuid();

        var identifier = UserIdentifier.Create(
            id,
            TenantKey.Single,
            TestUsers.Admin,
            UserIdentifierType.Email,
            "a@test.com",
            "a@test.com",
            now);

        await store.AddAsync(identifier, ct);

        var copy1 = await store.GetByIdAsync(id, ct);
        var copy2 = await store.GetByIdAsync(id, ct);

        Assert.NotNull(copy1);
        Assert.NotNull(copy2);

        var expectedVersion = copy1.Version;

        await store.DeleteAsync(
            copy1.Id,
            expectedVersion,
            now,
            ct);

        await Assert.ThrowsAsync<UAuthConcurrencyException>(
            () => store.DeleteAsync(
                copy2.Id,
                copy2.Version,
                now.AddMinutes(1),
                ct));

        var persisted = await store.GetByIdAsync(id, ct);

        Assert.NotNull(persisted);
        Assert.True(persisted.IsDeleted);
        Assert.Equal(now, persisted.DeletedAt);
        Assert.Equal(expectedVersion + 1, persisted.Version);
    }

    [Fact]
    public async Task Parallel_SetPrimary_should_conflict_deterministic()
    {
        var store = CreateStore();
        var now = Now;
        var id = Guid.NewGuid();

        var identifier = UserIdentifier.Create(id, TenantKey.Single, TestUsers.Admin, UserIdentifierType.Email, "a@test.com", "a@test.com", now);
        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        int success = 0;
        int conflicts = 0;

        var ct = TestContext.Current.CancellationToken;
        var snapshots = new SnapshotRendezvous(2);

        var tasks = Enumerable.Range(0, 2)
            .Select(_ => Task.Run(async () =>
            {
                try
                {
                    var copy = await store.GetByIdAsync(id, ct);

                    await snapshots.ArriveAsync(ct);

                    var expected = copy!.Version;
                    copy.SetPrimary(now);
                    await store.SaveAsync(copy, expected, ct);
                    Interlocked.Increment(ref success);
                }
                catch (UAuthConcurrencyException)
                {
                    Interlocked.Increment(ref conflicts);
                }
            }, ct))
            .ToArray();

        await Task.WhenAll(tasks);

        Assert.Equal(1, success);
        Assert.Equal(1, conflicts);

        var final = await store.GetByIdAsync(id, ct: TestContext.Current.CancellationToken);
        Assert.True(final!.IsPrimary);
        Assert.Equal(1, final.Version);
    }

    [Fact]
    public async Task Update_should_throw_concurrency_when_versions_conflict()
    {
        var store = CreateStore();
        var id = Guid.NewGuid();
        var now = Now;
        var tenant = TenantKey.Single;

        var identifier = UserIdentifier.Create(id, TenantKey.Single, TestUsers.Admin, UserIdentifierType.Email, "a@test.com", "a@test.com", now);
        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        var copy1 = await store.GetByIdAsync(id, ct: TestContext.Current.CancellationToken);
        var copy2 = await store.GetByIdAsync(id, ct: TestContext.Current.CancellationToken);

        var expected1 = copy1!.Version;
        copy1.ChangeValue("b@test.com", "b@test.com", now);
        await store.SaveAsync(copy1, expected1, ct: TestContext.Current.CancellationToken);

        var expected2 = copy2!.Version;
        copy2.ChangeValue("c@test.com", "c@test.com", now);

        await Assert.ThrowsAsync<UAuthConcurrencyException>(async () =>
        {
            await store.SaveAsync(copy2, expected2, ct: TestContext.Current.CancellationToken);
        });
    }

    [Fact]
    public async Task Parallel_updates_should_result_in_single_success_deterministic()
    {
        var store = CreateStore();
        var now = Now;
        var tenant = TenantKey.Single;
        var id = Guid.NewGuid();

        var identifier = UserIdentifier.Create(id, TenantKey.Single, TestUsers.Admin, UserIdentifierType.Email, "a@test.com", "a@test.com", now);
        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        int success = 0;
        int conflicts = 0;

        var ct = TestContext.Current.CancellationToken;
        var snapshots = new SnapshotRendezvous(2);

        var tasks = Enumerable.Range(0, 2)
            .Select(i => Task.Run(async () =>
            {
                try
                {
                    var copy = await store.GetByIdAsync(id, ct);
                    await snapshots.ArriveAsync(ct);
                    var expected = copy!.Version;

                    var newValue = i == 0
                        ? "x@test.com"
                        : "y@test.com";

                    copy.ChangeValue(newValue, newValue, now);
                    await store.SaveAsync(copy, expected, ct);
                    Interlocked.Increment(ref success);
                }
                catch (UAuthConcurrencyException)
                {
                    Interlocked.Increment(ref conflicts);
                }
            }, ct))
            .ToArray();

        await Task.WhenAll(tasks);

        Assert.Equal(1, success);
        Assert.Equal(1, conflicts);

        var final = await store.GetByIdAsync(id, ct: TestContext.Current.CancellationToken);

        Assert.NotNull(final);
        Assert.Equal(1, final!.Version);
    }

    [Fact]
    public async Task High_contention_updates_should_allow_only_one_success()
    {
        var store = CreateStore();
        var now = Now;
        var tenant = TenantKey.Single;
        var id = Guid.NewGuid();

        var identifier = UserIdentifier.Create(id, TenantKey.Single, TestUsers.Admin, UserIdentifierType.Email, "initial@test.com", "initial@test.com", now);
        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        int success = 0;
        int conflicts = 0;

        var tasks = Enumerable.Range(0, 20)
            .Select(i => Task.Run(async () =>
            {
                try
                {
                    var copy = await store.GetByIdAsync(id);
                    var expected = copy!.Version;

                    var newValue = $"user{i}@test.com";

                    copy.ChangeValue(newValue, newValue, now);

                    await store.SaveAsync(copy, expected);

                    Interlocked.Increment(ref success);
                }
                catch (UAuthConcurrencyException)
                {
                    Interlocked.Increment(ref conflicts);
                }
            }))
            .ToArray();

        await Task.WhenAll(tasks);

        Assert.True(success >= 1);
        Assert.Equal(20, success + conflicts);

        var final = await store.GetByIdAsync(id, ct: TestContext.Current.CancellationToken);
        Assert.Equal(success, final!.Version);
    }

    [Fact]
    public async Task High_contention_SetPrimary_should_allow_only_one_deterministic()
    {
        var store = CreateStore();
        var now = Now;
        var tenant = TenantKey.Single;

        var id = Guid.NewGuid();

        var identifier = UserIdentifier.Create(id, TenantKey.Single, TestUsers.Admin, UserIdentifierType.Email, "primary@test.com", "primary@test.com", now);
        await store.AddAsync(identifier, ct: TestContext.Current.CancellationToken);

        int success = 0;
        int conflicts = 0;

        var ct = TestContext.Current.CancellationToken;
        var snapshots = new SnapshotRendezvous(20);

        var tasks = Enumerable.Range(0, 20)
            .Select(_ => Task.Run(async () =>
            {
                try
                {
                    var copy = await store.GetByIdAsync(id, ct);

                    await snapshots.ArriveAsync(ct);

                    var expected = copy!.Version;
                    copy.SetPrimary(now);
                    await store.SaveAsync(copy, expected, ct);
                    Interlocked.Increment(ref success);
                }
                catch (UAuthConcurrencyException)
                {
                    Interlocked.Increment(ref conflicts);
                }
            }, ct))
            .ToArray();

        await Task.WhenAll(tasks);

        Assert.Equal(1, success);
        Assert.Equal(19, conflicts);

        var final = await store.GetByIdAsync(id, ct: TestContext.Current.CancellationToken);

        Assert.True(final!.IsPrimary);
        Assert.Equal(1, final.Version);
    }

    [Fact]
    public async Task Two_identifiers_racing_for_primary_should_allow_both_and_preserve_single_primary()
    {
        var atomicContext = new InMemoryAtomicContextAccessor();
        var coordinator = new InMemoryAtomicCoordinator();

        var atomicExecutor = new InMemoryUAuthAtomicExecutor(
            coordinator,
            atomicContext);

        var store = CreateStore(atomicContext);

        var now = Now;
        var ct = TestContext.Current.CancellationToken;
        var tenant = TenantKey.Single;
        var user = TestUsers.Admin;

        var id1 = Guid.NewGuid();
        var id2 = Guid.NewGuid();

        var identifier1 = UserIdentifier.Create(
            id1,
            tenant,
            user,
            UserIdentifierType.Email,
            "a@test.com",
            "a@test.com",
            now);

        var identifier2 = UserIdentifier.Create(
            id2,
            tenant,
            user,
            UserIdentifierType.Email,
            "b@test.com",
            "b@test.com",
            now);

        await store.AddAsync(identifier1, ct);
        await store.AddAsync(identifier2, ct);

        var start = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var success = 0;

        async Task AssignPrimaryAsync(Guid id)
        {
            var copy = await store.GetByIdAsync(id, ct);

            Assert.NotNull(copy);

            var expectedVersion = copy.Version;

            await start.Task.WaitAsync(SnapshotTimeout, ct);

            await atomicExecutor.ExecuteAsync(
                async atomicCt =>
                {
                    await store.SetPrimaryAsync(
                        id,
                        expectedVersion,
                        now,
                        atomicCt);
                },
                UAuthAtomicRequirement.Serializable,
                ct);

            Interlocked.Increment(ref success);
        }

        var first = AssignPrimaryAsync(id1);
        var second = AssignPrimaryAsync(id2);

        start.SetResult(true);

        await Task.WhenAll(first, second);

        Assert.Equal(2, success);

        var all = await store.GetByUserAsync(user, ct);

        Assert.Equal(2, all.Count);

        var primary = Assert.Single(
            all,
            x => x.Type == UserIdentifierType.Email &&
                 x.IsPrimary);

        var nonPrimary = Assert.Single(
            all,
            x => x.Type == UserIdentifierType.Email &&
                 !x.IsPrimary);

        Assert.NotEqual(primary.Id, nonPrimary.Id);

        Assert.Equal(1, primary.Version);
        Assert.Equal(2, nonPrimary.Version);

        Assert.All(all, x => Assert.False(x.IsDeleted));
    }

    // All competitors must read the same persisted version before any save is allowed.
    private sealed class SnapshotRendezvous(int participantCount)
    {
        private readonly TaskCompletionSource _allRead = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _remaining = participantCount;

        public async Task ArriveAsync(CancellationToken ct)
        {
            if (Interlocked.Decrement(ref _remaining) == 0)
                _allRead.TrySetResult();

            try
            {
                await _allRead.Task.WaitAsync(SnapshotTimeout, ct);
            }
            catch (TimeoutException ex)
            {
                throw new TimeoutException(
                    $"{Volatile.Read(ref _remaining)} of {participantCount} identifier snapshots did not arrive.", ex);
            }
        }
    }

    private static InMemoryUserIdentifierStore CreateStore()
    {
        return CreateStore(new InMemoryAtomicContextAccessor());
    }

    private static InMemoryUserIdentifierStore CreateStore(InMemoryAtomicContextAccessor atomicContext)
    {
        return new InMemoryUserIdentifierStore(
            new TenantExecutionContext(TenantKeys.Single),
            atomicContext,
            new UAuthPaginationOptions());
    }
}
