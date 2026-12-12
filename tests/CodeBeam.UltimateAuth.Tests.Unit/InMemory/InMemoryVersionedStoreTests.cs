using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.InMemory;
using AwesomeAssertions;

namespace CodeBeam.UltimateAuth.Tests.Unit.InMemory;

public sealed class InMemoryVersionedStoreTests
{
    private static readonly DateTimeOffset Now = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task AddAsync_WithoutAtomicContext_ShouldPersistEntity()
    {
        var accessor = new InMemoryAtomicContextAccessor();
        var store = new TestStore(accessor);
        var ct = TestContext.Current.CancellationToken;

        var entity = TestEntity.Create("entity-1", "initial");

        await store.AddAsync(entity, ct);

        var stored = await store.GetAsync("entity-1", ct);

        stored.Should().NotBeNull();
        stored!.Value.Should().Be("initial");
        stored.Version.Should().Be(0);
    }

    [Fact]
    public async Task AddAsync_WithAtomicContext_WhenRolledBack_ShouldRemoveEntity()
    {
        var accessor = new InMemoryAtomicContextAccessor();
        var atomic = new InMemoryAtomicContext();
        var ct = TestContext.Current.CancellationToken;

        accessor.Current = atomic;

        var store = new TestStore(accessor);

        await store.AddAsync(
            TestEntity.Create("entity-1", "initial"),
            ct);

        (await store.ExistsAsync("entity-1", ct))
            .Should()
            .BeTrue();

        atomic.Rollback();

        accessor.Current = null;

        (await store.ExistsAsync("entity-1", ct))
            .Should()
            .BeFalse();
    }

    [Fact]
    public async Task SaveAsync_WithAtomicContext_WhenRolledBack_ShouldRestorePreviousEntity()
    {
        var accessor = new InMemoryAtomicContextAccessor();
        var store = new TestStore(accessor);
        var ct = TestContext.Current.CancellationToken;

        await store.AddAsync(
            TestEntity.Create("entity-1", "initial"),
            ct);

        var atomic = new InMemoryAtomicContext();
        accessor.Current = atomic;

        var entity = await store.GetAsync("entity-1", ct);

        entity!.Value = "updated";

        await store.SaveAsync(
            entity,
            expectedVersion: 0,
            ct: ct);

        var updated = await store.GetAsync("entity-1", ct);

        updated!.Value.Should().Be("updated");
        updated.Version.Should().Be(1);

        atomic.Rollback();

        accessor.Current = null;

        var restored = await store.GetAsync("entity-1", ct);

        restored.Should().NotBeNull();
        restored!.Value.Should().Be("initial");
        restored.Version.Should().Be(0);
    }

    [Fact]
    public async Task RemoveCore_WithAtomicContext_WhenRolledBack_ShouldRestoreEntity()
    {
        var accessor = new InMemoryAtomicContextAccessor();
        var store = new TestStore(accessor);
        var ct = TestContext.Current.CancellationToken;

        await store.AddAsync(
            TestEntity.Create("entity-1", "initial"),
            ct);

        var atomic = new InMemoryAtomicContext();
        accessor.Current = atomic;

        store.Remove(
            "entity-1",
            expectedVersion: 0);

        (await store.ExistsAsync("entity-1", ct))
            .Should()
            .BeFalse();

        atomic.Rollback();

        accessor.Current = null;

        var restored = await store.GetAsync("entity-1", ct);

        restored.Should().NotBeNull();
        restored!.Value.Should().Be("initial");
        restored.Version.Should().Be(0);
        restored.IsDeleted.Should().BeFalse();
        restored.DeletedAt.Should().BeNull();
    }

    [Fact]
    public async Task UpdateCore_WhenSoftDeletedAndRolledBack_ShouldRestoreEntity()
    {
        var accessor = new InMemoryAtomicContextAccessor();
        var store = new TestStore(accessor);
        var ct = TestContext.Current.CancellationToken;

        await store.AddAsync(
            TestEntity.Create("entity-1", "initial"),
            ct);

        var atomic = new InMemoryAtomicContext();
        accessor.Current = atomic;

        var changed = store.Update(
            "entity-1",
            expectedVersion: 0,
            entity => entity.MarkDeleted(Now));

        changed.Should().BeTrue();

        var deleted = await store.GetAsync("entity-1", ct);

        deleted.Should().NotBeNull();
        deleted!.IsDeleted.Should().BeTrue();
        deleted.DeletedAt.Should().Be(Now);
        deleted.Version.Should().Be(1);

        (await store.ExistsAsync("entity-1", ct))
            .Should()
            .BeTrue();

        atomic.Rollback();

        accessor.Current = null;

        var restored = await store.GetAsync("entity-1", ct);

        restored.Should().NotBeNull();
        restored!.IsDeleted.Should().BeFalse();
        restored.DeletedAt.Should().BeNull();
        restored.Version.Should().Be(0);
        restored.Value.Should().Be("initial");
    }

    [Fact]
    public async Task UpdateCore_WhenRestoredAndRolledBack_ShouldRestoreDeletedState()
    {
        var accessor = new InMemoryAtomicContextAccessor();
        var store = new TestStore(accessor);
        var ct = TestContext.Current.CancellationToken;

        await store.AddAsync(
            TestEntity.Create("entity-1", "initial"),
            ct);

        var deletedAt = Now.AddDays(-30);

        store.Update(
            "entity-1",
            expectedVersion: 0,
            entity => entity.MarkDeleted(deletedAt));

        var atomic = new InMemoryAtomicContext();
        accessor.Current = atomic;

        var changed = store.Update(
            "entity-1",
            expectedVersion: 1,
            entity => entity.Restore(Now));

        changed.Should().BeTrue();

        var restored = await store.GetAsync("entity-1", ct);

        restored.Should().NotBeNull();
        restored!.IsDeleted.Should().BeFalse();
        restored.DeletedAt.Should().BeNull();
        restored.Version.Should().Be(2);

        atomic.Rollback();

        accessor.Current = null;

        var rolledBack = await store.GetAsync("entity-1", ct);

        rolledBack.Should().NotBeNull();
        rolledBack!.IsDeleted.Should().BeTrue();
        rolledBack.DeletedAt.Should().Be(deletedAt);
        rolledBack.Version.Should().Be(1);
        rolledBack.Value.Should().Be("initial");
    }

    [Fact]
    public async Task RemoveCore_WhenDeletedEntityIsRemovedAndRolledBack_ShouldRestoreDeletedState()
    {
        var accessor = new InMemoryAtomicContextAccessor();
        var store = new TestStore(accessor);
        var ct = TestContext.Current.CancellationToken;

        await store.AddAsync(
            TestEntity.Create("entity-1", "initial"),
            ct);

        var deletedAt = Now.AddDays(-30);

        store.Update(
            "entity-1",
            expectedVersion: 0,
            entity => entity.MarkDeleted(deletedAt));

        var atomic = new InMemoryAtomicContext();
        accessor.Current = atomic;

        store.Remove(
            "entity-1",
            expectedVersion: 1);

        (await store.ExistsAsync("entity-1", ct))
            .Should()
            .BeFalse();

        atomic.Rollback();

        accessor.Current = null;

        var restored = await store.GetAsync("entity-1", ct);

        restored.Should().NotBeNull();
        restored!.IsDeleted.Should().BeTrue();
        restored.DeletedAt.Should().Be(deletedAt);
        restored.Version.Should().Be(1);
        restored.Value.Should().Be("initial");
    }

    [Fact]
    public async Task UpdateCore_WhenTransitionReturnsNull_ShouldNotChangeEntity()
    {
        var accessor = new InMemoryAtomicContextAccessor();
        var store = new TestStore(accessor);
        var ct = TestContext.Current.CancellationToken;

        await store.AddAsync(
            TestEntity.Create("entity-1", "initial"),
            ct);

        var atomic = new InMemoryAtomicContext();
        accessor.Current = atomic;

        var changed = store.Update(
            "entity-1",
            expectedVersion: 0,
            _ => null);

        changed.Should().BeFalse();

        var stored = await store.GetAsync("entity-1", ct);

        stored.Should().NotBeNull();
        stored!.Value.Should().Be("initial");
        stored.Version.Should().Be(0);

        atomic.Rollback();

        accessor.Current = null;

        var rolledBack = await store.GetAsync("entity-1", ct);

        rolledBack.Should().NotBeNull();
        rolledBack!.Value.Should().Be("initial");
        rolledBack.Version.Should().Be(0);
    }

    [Fact]
    public async Task RemoveCore_WhenValidationFails_ShouldPreserveEntity()
    {
        var accessor = new InMemoryAtomicContextAccessor();
        var store = new TestStore(accessor);
        var ct = TestContext.Current.CancellationToken;

        await store.AddAsync(
            TestEntity.Create("entity-1", "initial"),
            ct);

        var atomic = new InMemoryAtomicContext();
        accessor.Current = atomic;

        var act = () => store.Remove(
            "entity-1",
            expectedVersion: 0,
            validate: _ => throw new InvalidOperationException(
                "Removal rejected"));

        act.Should()
            .Throw<InvalidOperationException>()
            .WithMessage("Removal rejected");

        var stored = await store.GetAsync("entity-1", ct);

        stored.Should().NotBeNull();
        stored!.Value.Should().Be("initial");
        stored.Version.Should().Be(0);

        atomic.Rollback();

        accessor.Current = null;

        (await store.ExistsAsync("entity-1", ct))
            .Should()
            .BeTrue();
    }

    [Fact]
    public async Task MultipleOperations_WhenRolledBack_ShouldRestoreOriginalState()
    {
        var accessor = new InMemoryAtomicContextAccessor();
        var store = new TestStore(accessor);
        var ct = TestContext.Current.CancellationToken;

        await store.AddAsync(
            TestEntity.Create("existing", "original"),
            ct);

        var atomic = new InMemoryAtomicContext();
        accessor.Current = atomic;

        // ADD
        await store.AddAsync(
            TestEntity.Create("new", "created"),
            ct);

        // UPDATE
        var existing = await store.GetAsync("existing", ct);

        existing!.Value = "updated";

        await store.SaveAsync(
            existing,
            expectedVersion: 0,
            ct: ct);

        // SOFT DELETE
        store.Update(
            "new",
            expectedVersion: 0,
            entity => entity.MarkDeleted(Now));

        // RESTORE
        store.Update(
            "new",
            expectedVersion: 1,
            entity => entity.Restore(Now));

        // SOFT DELETE AGAIN
        store.Update(
            "new",
            expectedVersion: 2,
            entity => entity.MarkDeleted(Now));

        // PHYSICAL REMOVE
        store.Remove(
            "new",
            expectedVersion: 3);

        (await store.ExistsAsync("new", ct))
            .Should()
            .BeFalse();

        atomic.Rollback();

        accessor.Current = null;

        var restoredExisting =
            await store.GetAsync("existing", ct);

        restoredExisting.Should().NotBeNull();
        restoredExisting!.Value.Should().Be("original");
        restoredExisting.Version.Should().Be(0);
        restoredExisting.IsDeleted.Should().BeFalse();

        (await store.ExistsAsync("new", ct))
            .Should()
            .BeFalse();
    }

    [Fact]
    public void Rollback_ShouldExecuteActionsInReverseOrder()
    {
        var atomic = new InMemoryAtomicContext();

        var calls = new List<int>();

        atomic.RegisterRollback(() => calls.Add(1));
        atomic.RegisterRollback(() => calls.Add(2));
        atomic.RegisterRollback(() => calls.Add(3));

        atomic.Rollback();

        calls.Should().Equal(3, 2, 1);
    }

    [Fact]
    public void Rollback_WhenActionFails_ShouldContinueExecutingRemainingActions()
    {
        var atomic = new InMemoryAtomicContext();

        var calls = new List<int>();

        atomic.RegisterRollback(
            () => calls.Add(1));

        atomic.RegisterRollback(
            () => throw new InvalidOperationException(
                "rollback failed"));

        atomic.RegisterRollback(
            () => calls.Add(3));

        var act = atomic.Rollback;

        act.Should()
            .Throw<AggregateException>()
            .Which.InnerExceptions.Should()
            .ContainSingle()
            .Which.Message.Should()
            .Be("rollback failed");

        calls.Should().Equal(3, 1);
    }

    [Fact]
    public void RegisterRollback_WithNullAction_ShouldThrow()
    {
        var atomic = new InMemoryAtomicContext();

        var act = () =>
            atomic.RegisterRollback(null!);

        act.Should()
            .Throw<ArgumentNullException>();
    }

    [Fact]
    public async Task AtomicContextAccessor_ShouldFlowAcrossAwait()
    {
        var accessor = new InMemoryAtomicContextAccessor();
        var atomic = new InMemoryAtomicContext();

        accessor.Current = atomic;

        await Task.Yield();

        accessor.Current.Should().BeSameAs(atomic);

        accessor.Current = null;
    }

    private sealed class TestStore
        : InMemoryVersionedStore<TestEntity, string>
    {
        public TestStore(
            InMemoryAtomicContextAccessor atomicContext)
            : base(atomicContext)
        {
        }

        protected override string GetKey(TestEntity entity)
            => entity.Id;

        public bool Update(
            string key,
            long expectedVersion,
            Func<TestEntity, TestEntity?> transition)
        {
            return UpdateCore(
                key,
                expectedVersion,
                transition);
        }

        public void Remove(
            string key,
            long expectedVersion,
            Action<TestEntity>? validate = null)
        {
            RemoveCore(
                key,
                expectedVersion,
                validate ?? (_ => { }));
        }
    }

    private sealed class TestEntity :
        IVersionedEntity,
        IEntitySnapshot<TestEntity>,
        ISoftDeletable<TestEntity>
    {
        public required string Id { get; init; }

        public required string Value { get; set; }

        public long Version { get; set; }

        public bool IsDeleted { get; private set; }

        public DateTimeOffset? DeletedAt { get; private set; }

        public static TestEntity Create(
            string id,
            string value)
        {
            return new TestEntity
            {
                Id = id,
                Value = value,
                Version = 0
            };
        }

        public TestEntity Snapshot()
        {
            return new TestEntity
            {
                Id = Id,
                Value = Value,
                Version = Version,
                IsDeleted = IsDeleted,
                DeletedAt = DeletedAt
            };
        }

        public TestEntity MarkDeleted(DateTimeOffset now)
        {
            var snapshot = Snapshot();

            snapshot.IsDeleted = true;
            snapshot.DeletedAt = now;

            return snapshot;
        }

        public TestEntity Restore(DateTimeOffset now)
        {
            var snapshot = Snapshot();

            snapshot.IsDeleted = false;
            snapshot.DeletedAt = null;

            return snapshot;
        }
    }
}
