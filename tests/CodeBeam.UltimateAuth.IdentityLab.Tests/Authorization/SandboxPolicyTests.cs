using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.IdentityLab.Domain;
using CodeBeam.UltimateAuth.IdentityLab.Policy;
using CodeBeam.UltimateAuth.IdentityLab.Services;

namespace CodeBeam.UltimateAuth.IdentityLab.Tests.Authorization;

public sealed class SandboxPolicyTests(PostgresFixture postgres) : IClassFixture<PostgresFixture>
{
    public static TheoryData<string> TargetActions => new()
    {
        UAuthActions.UserProfiles.GetAdmin,
        UAuthActions.UserProfiles.UpdateAdmin,
        UAuthActions.Users.DeleteAdmin,
        UAuthActions.Sessions.GetChainAdmin,
        UAuthActions.Sessions.RevokeAllChainsAdmin,
        UAuthActions.Authorization.Roles.GetAdmin,

        // Lifecycle actions
        UAuthActions.UserProfiles.RestoreAdmin,
        UAuthActions.UserIdentifiers.RestoreAdmin,
        UAuthActions.Credentials.RestoreAdmin,

        // Profile listing
        UAuthActions.UserProfiles.ListAdmin
    };

    [Theory]
    [MemberData(nameof(TargetActions))]
    public async Task Owner_cannot_access_foreign_or_missing_targets(string action)
    {
        await using var db = await postgres.CreateAsync();
        await db.SeedAsync();
        var before = await db.SnapshotAsync();
        var policy = new SandboxUAuthAccessPolicy(db, new LabRootResolver(), new());
        foreach (var target in new UserKey?[] { LabDatabase.MemberB, LabDatabase.OwnerB,
            UserKey.FromString("nonexistent"), null })
        {
            var denied = await policy.DecideAsync(Contexts.Create(action, LabDatabase.OwnerA, target), TestContext.Current.CancellationToken);
            Assert.True(denied.IsDenied);
        }
        Assert.True((await policy.DecideAsync(Contexts.Create(action,
            LabDatabase.OwnerA, LabDatabase.MemberA), TestContext.Current.CancellationToken)).IsAllowed);
        Assert.Equal(before, await db.SnapshotAsync());
    }

    [Theory]
    [InlineData(SandboxStatus.Passive, false)]
    [InlineData(SandboxStatus.Suspended, true)]
    public async Task Inactive_sandbox_blocks_writes_and_suspension_also_blocks_reads(SandboxStatus status, bool readDenied)
    {
        await using var db = await postgres.CreateAsync();
        await db.SeedAsync();
        await db.SetStatusAsync(status);
        var policy = new SandboxUAuthAccessPolicy(db, new LabRootResolver(), new());
        Assert.True((await policy.DecideAsync(Contexts.Create(UAuthActions.UserProfiles.UpdateAdmin,
            LabDatabase.OwnerA, LabDatabase.MemberA), TestContext.Current.CancellationToken)).IsDenied);
        Assert.Equal(readDenied, (await policy.DecideAsync(Contexts.Create(UAuthActions.UserProfiles.GetAdmin,
            LabDatabase.OwnerA, LabDatabase.MemberA), TestContext.Current.CancellationToken)).IsDenied);
    }

    [Fact]
    public async Task Members_cannot_manage_users_and_owners_cannot_be_deleted()
    {
        await using var db = await postgres.CreateAsync();
        await db.SeedAsync();
        var policy = new SandboxUAuthAccessPolicy(db, new LabRootResolver(), new());
        Assert.Equal("sandbox_owner_required", (await policy.DecideAsync(Contexts.Create(
            UAuthActions.Users.DeleteAdmin, LabDatabase.MemberA, LabDatabase.OwnerA), TestContext.Current.CancellationToken)).DenyReason);
        Assert.Equal("sandbox_owner_cannot_be_deleted", (await policy.DecideAsync(Contexts.Create(
            UAuthActions.Users.DeleteAdmin, LabDatabase.OwnerA, LabDatabase.OwnerA), TestContext.Current.CancellationToken)).DenyReason);
        Assert.Equal("sandbox_owner_cannot_delete_self", (await policy.DecideAsync(Contexts.Create(
            UAuthActions.Users.DeleteSelf, LabDatabase.OwnerA, LabDatabase.OwnerA), TestContext.Current.CancellationToken)).DenyReason);
    }

    [Fact]
    public async Task Batch_read_checks_every_target_and_requires_nonempty_targets()
    {
        await using var db = await postgres.CreateAsync();
        await db.SeedAsync();
        var policy = new SandboxUAuthAccessPolicy(db, new LabRootResolver(), new());
        foreach (var targets in new[] { Array.Empty<UserKey>(), new[] { LabDatabase.MemberA, LabDatabase.MemberB } })
            Assert.True((await policy.DecideAsync(Contexts.Create(UAuthActions.Users.GetByKeysAdmin,
                LabDatabase.OwnerA, targets: targets), TestContext.Current.CancellationToken)).IsDenied);
        Assert.True((await policy.DecideAsync(Contexts.Create(UAuthActions.Users.GetByKeysAdmin,
            LabDatabase.OwnerA, targets: new[] { LabDatabase.MemberA, LabDatabase.OwnerA }), TestContext.Current.CancellationToken)).IsAllowed);
    }

    [Theory]
    [InlineData(UAuthActions.Users.PurgeAdmin)]
    [InlineData(UAuthActions.UserProfiles.PurgeAdmin)]
    [InlineData(UAuthActions.UserIdentifiers.PurgeAdmin)]
    [InlineData(UAuthActions.Credentials.PurgeAdmin)]
    [InlineData(UAuthActions.Authorization.Roles.PurgeAdmin)]
    public async Task Owner_cannot_purge_entities(string action)
    {
        await using var db = await postgres.CreateAsync();

        await db.SeedAsync();

        var before = await db.SnapshotAsync();

        var policy = new SandboxUAuthAccessPolicy(
            db,
            new LabRootResolver(),
            new());

        var ct = TestContext.Current.CancellationToken;

        var target = action.StartsWith(
            "authorization.roles.",
            StringComparison.Ordinal)
                ? (UserKey?)null
                : LabDatabase.MemberA;

        var context = Contexts.Create(
            action,
            LabDatabase.OwnerA,
            target);

        Assert.True(policy.AppliesTo(context));

        var result = await policy.DecideAsync(context, ct);

        Assert.True(result.IsDenied);

        Assert.Equal(
            "sandbox_operation_restricted",
            result.DenyReason);

        Assert.Equal(before, await db.SnapshotAsync());
    }

    [Theory]
    [InlineData(UAuthActions.Users.PurgeAdmin)]
    [InlineData(UAuthActions.UserProfiles.PurgeAdmin)]
    [InlineData(UAuthActions.UserIdentifiers.PurgeAdmin)]
    [InlineData(UAuthActions.Credentials.PurgeAdmin)]
    [InlineData(UAuthActions.Authorization.Roles.PurgeAdmin)]
    public async Task Member_cannot_purge_entities(string action)
    {
        await using var db = await postgres.CreateAsync();

        await db.SeedAsync();

        var policy = new SandboxUAuthAccessPolicy(
            db,
            new LabRootResolver(),
            new());

        var target = action.StartsWith(
            "authorization.roles.",
            StringComparison.Ordinal)
                ? (UserKey?)null
                : LabDatabase.OwnerA;

        var result = await policy.DecideAsync(
            Contexts.Create(
                action,
                LabDatabase.MemberA,
                target),
            TestContext.Current.CancellationToken);

        Assert.True(result.IsDenied);

        Assert.Equal(
            "sandbox_operation_restricted",
            result.DenyReason);
    }

    [Theory]
    [InlineData(UAuthActions.Users.RestoreAdmin)]
    [InlineData(UAuthActions.Authorization.Roles.RestoreAdmin)]
    public async Task Owner_cannot_restore_accounts_or_roles(string action)
    {
        await using var db = await postgres.CreateAsync();

        await db.SeedAsync();

        var policy = new SandboxUAuthAccessPolicy(
            db,
            new LabRootResolver(),
            new());

        var target = action == UAuthActions.Users.RestoreAdmin
            ? (UserKey?)LabDatabase.MemberA
            : null;

        var result = await policy.DecideAsync(
            Contexts.Create(
                action,
                LabDatabase.OwnerA,
                target),
            TestContext.Current.CancellationToken);

        Assert.True(result.IsDenied);

        Assert.Equal(
            "sandbox_operation_restricted",
            result.DenyReason);
    }

    [Theory]
    [InlineData(UAuthActions.UserProfiles.RestoreAdmin)]
    [InlineData(UAuthActions.UserIdentifiers.RestoreAdmin)]
    [InlineData(UAuthActions.Credentials.RestoreAdmin)]
    public async Task Member_cannot_restore_other_users_entities(string action)
    {
        await using var db = await postgres.CreateAsync();

        await db.SeedAsync();

        var policy = new SandboxUAuthAccessPolicy(
            db,
            new LabRootResolver(),
            new());

        var result = await policy.DecideAsync(
            Contexts.Create(
                action,
                LabDatabase.MemberA,
                LabDatabase.OwnerA),
            TestContext.Current.CancellationToken);

        Assert.True(result.IsDenied);

        Assert.Equal(
            "sandbox_owner_required",
            result.DenyReason);
    }

    [Theory]
    [InlineData(UAuthActions.UserProfiles.RestoreSelf)]
    [InlineData(UAuthActions.UserIdentifiers.RestoreSelf)]
    public async Task Active_sandbox_members_can_restore_own_entities(string action)
    {
        await using var db = await postgres.CreateAsync();

        await db.SeedAsync();

        var before = await db.SnapshotAsync();

        var policy = new SandboxUAuthAccessPolicy(
            db,
            new LabRootResolver(),
            new());

        var ct = TestContext.Current.CancellationToken;

        foreach (var actor in new[]
        {
        LabDatabase.OwnerA,
        LabDatabase.MemberA
    })
        {
            var context = Contexts.Create(
                action,
                actor,
                actor);

            Assert.True(policy.AppliesTo(context));

            var result = await policy.DecideAsync(
                context, ct);

            Assert.True(
                result.IsAllowed,
                result.DenyReason);
        }

        Assert.Equal(before, await db.SnapshotAsync());
    }

    [Theory]
    [InlineData(SandboxStatus.Passive)]
    [InlineData(SandboxStatus.Suspended)]
    public async Task Inactive_sandbox_blocks_restore_operations(SandboxStatus status)
    {
        await using var db = await postgres.CreateAsync();

        await db.SeedAsync();

        await db.SetStatusAsync(status);

        var policy = new SandboxUAuthAccessPolicy(
            db,
            new LabRootResolver(),
            new());

        var ct = TestContext.Current.CancellationToken;

        string[] selfActions =
        [
            UAuthActions.UserProfiles.RestoreSelf,
        UAuthActions.UserIdentifiers.RestoreSelf
        ];

        string[] adminActions =
        [
            UAuthActions.UserProfiles.RestoreAdmin,
        UAuthActions.UserIdentifiers.RestoreAdmin,
        UAuthActions.Credentials.RestoreAdmin
        ];

        var expectedReason =
            status == SandboxStatus.Suspended
                ? "sandbox_suspended"
                : "sandbox_read_only";

        foreach (var action in selfActions)
        {
            var result = await policy.DecideAsync(
                Contexts.Create(
                    action,
                    LabDatabase.MemberA,
                    LabDatabase.MemberA),
                ct);

            Assert.True(result.IsDenied);

            Assert.Equal(
                expectedReason,
                result.DenyReason);
        }

        foreach (var action in adminActions)
        {
            var result = await policy.DecideAsync(
                Contexts.Create(
                    action,
                    LabDatabase.OwnerA,
                    LabDatabase.MemberA),
                ct);

            Assert.True(result.IsDenied);

            Assert.Equal(
                expectedReason,
                result.DenyReason);
        }
    }

    [Theory]
    [InlineData(SandboxStatus.Active, false)]
    [InlineData(SandboxStatus.Passive, false)]
    [InlineData(SandboxStatus.Suspended, true)]
    public async Task Profile_listing_respects_sandbox_status(SandboxStatus status, bool denied)
    {
        await using var db = await postgres.CreateAsync();

        await db.SeedAsync();

        await db.SetStatusAsync(status);

        var policy = new SandboxUAuthAccessPolicy(
            db,
            new LabRootResolver(),
            new());

        var ct = TestContext.Current.CancellationToken;

        var selfResult = await policy.DecideAsync(
            Contexts.Create(
                UAuthActions.UserProfiles.ListSelf,
                LabDatabase.MemberA,
                LabDatabase.MemberA),
            ct);

        var adminResult = await policy.DecideAsync(
            Contexts.Create(
                UAuthActions.UserProfiles.ListAdmin,
                LabDatabase.OwnerA,
                LabDatabase.MemberA),
            ct);

        Assert.Equal(denied, selfResult.IsDenied);
        Assert.Equal(denied, adminResult.IsDenied);

        if (denied)
        {
            Assert.Equal(
                "sandbox_suspended",
                selfResult.DenyReason);

            Assert.Equal(
                "sandbox_suspended",
                adminResult.DenyReason);
        }
    }
}
