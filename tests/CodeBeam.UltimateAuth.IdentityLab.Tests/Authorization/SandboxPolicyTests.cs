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

        // Account lifecycle
        UAuthActions.Users.RestoreAdmin,
        UAuthActions.Users.PurgeAdmin,

        // Profile lifecycle
        UAuthActions.UserProfiles.RestoreAdmin,
        UAuthActions.UserProfiles.PurgeAdmin,

        // Identifier lifecycle
        UAuthActions.UserIdentifiers.RestoreAdmin,
        UAuthActions.UserIdentifiers.PurgeAdmin,

        // Credential lifecycle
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

    [Theory]
    [InlineData(UAuthActions.Users.DeleteAdmin)]
    [InlineData(UAuthActions.Users.RestoreAdmin)]
    [InlineData(UAuthActions.Users.PurgeAdmin)]
    public async Task Members_cannot_manage_user_lifecycle_and_owner_accounts_are_protected(string action)
    {
        var ct = TestContext.Current.CancellationToken;

        await using var db = await postgres.CreateAsync();
        await db.SeedAsync();

        var before = await db.SnapshotAsync();

        var policy = new SandboxUAuthAccessPolicy(db, new LabRootResolver(), new());

        var memberResult = await policy.DecideAsync(
            Contexts.Create(
                action,
                LabDatabase.MemberA,
                LabDatabase.OwnerA),
            ct);

        Assert.True(memberResult.IsDenied);
        Assert.Equal("sandbox_owner_required", memberResult.DenyReason);

        var ownerResult = await policy.DecideAsync(
            Contexts.Create(
                action,
                LabDatabase.OwnerA,
                LabDatabase.OwnerA),
            ct);

        Assert.True(ownerResult.IsDenied);
        Assert.Equal("sandbox_owner_lifecycle_restricted", ownerResult.DenyReason);

        var selfDeleteResult = await policy.DecideAsync(
            Contexts.Create(
                UAuthActions.Users.DeleteSelf,
                LabDatabase.OwnerA,
                LabDatabase.OwnerA),
            ct);

        Assert.True(selfDeleteResult.IsDenied);
        Assert.Equal(
            "sandbox_owner_cannot_delete_self",
            selfDeleteResult.DenyReason);

        Assert.Equal(before, await db.SnapshotAsync());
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
    [InlineData(UAuthActions.Credentials.PurgeAdmin)]
    [InlineData(UAuthActions.Authorization.Roles.PurgeAdmin)]
    public async Task Owner_cannot_purge_restricted_entities(string action)
    {
        var ct = TestContext.Current.CancellationToken;

        await using var db = await postgres.CreateAsync();
        await db.SeedAsync();

        var before = await db.SnapshotAsync();

        var policy = new SandboxUAuthAccessPolicy(
            db, new LabRootResolver(), new());

        var target = action == UAuthActions.Authorization.Roles.PurgeAdmin
            ? (UserKey?)null
            : LabDatabase.MemberA;

        var context = Contexts.Create(
            action,
            LabDatabase.OwnerA,
            target);

        Assert.True(policy.AppliesTo(context));

        var result = await policy.DecideAsync(context, ct);

        Assert.True(result.IsDenied);
        Assert.Equal("sandbox_operation_restricted", result.DenyReason);
        Assert.Equal(before, await db.SnapshotAsync());
    }

    [Theory]
    [InlineData(UAuthActions.Users.PurgeAdmin, "sandbox_owner_required")]
    [InlineData(UAuthActions.UserProfiles.PurgeAdmin, "sandbox_owner_required")]
    [InlineData(UAuthActions.UserIdentifiers.PurgeAdmin, "sandbox_owner_required")]
    [InlineData(UAuthActions.Credentials.PurgeAdmin, "sandbox_operation_restricted")]
    [InlineData(UAuthActions.Authorization.Roles.PurgeAdmin, "sandbox_operation_restricted")]
    public async Task Member_cannot_purge_entities(string action, string expectedReason)
    {
        var ct = TestContext.Current.CancellationToken;

        await using var db = await postgres.CreateAsync();
        await db.SeedAsync();

        var before = await db.SnapshotAsync();

        var policy = new SandboxUAuthAccessPolicy(
            db, new LabRootResolver(), new());

        var target = action == UAuthActions.Authorization.Roles.PurgeAdmin
            ? (UserKey?)null
            : LabDatabase.OwnerA;

        var result = await policy.DecideAsync(
            Contexts.Create(
                action,
                LabDatabase.MemberA,
                target),
            ct);

        Assert.True(result.IsDenied);
        Assert.Equal(expectedReason, result.DenyReason);

        Assert.Equal(before, await db.SnapshotAsync());
    }

    [Fact]
    public async Task Owner_cannot_restore_global_roles()
    {
        var ct = TestContext.Current.CancellationToken;

        await using var db = await postgres.CreateAsync();
        await db.SeedAsync();

        var before = await db.SnapshotAsync();

        var policy = new SandboxUAuthAccessPolicy(db, new LabRootResolver(), new());

        var result = await policy.DecideAsync(
            Contexts.Create(UAuthActions.Authorization.Roles.RestoreAdmin, LabDatabase.OwnerA, null),
            ct);

        Assert.True(result.IsDenied);
        Assert.Equal("sandbox_operation_restricted", result.DenyReason);
        Assert.Equal(before, await db.SnapshotAsync());
    }

    [Theory]
    [InlineData(UAuthActions.Users.RestoreAdmin)]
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

    [Theory]
    [InlineData(SandboxStatus.Passive, "sandbox_read_only")]
    [InlineData(SandboxStatus.Suspended, "sandbox_suspended")]
    public async Task Inactive_sandbox_blocks_purge_operations(SandboxStatus status, string expectedReason)
    {
        var ct = TestContext.Current.CancellationToken;

        await using var db = await postgres.CreateAsync();
        await db.SeedAsync();
        await db.SetStatusAsync(status);

        var before = await db.SnapshotAsync();

        var policy = new SandboxUAuthAccessPolicy(
            db, new LabRootResolver(), new());

        string[] actions =
        [
            UAuthActions.Users.PurgeAdmin,
            UAuthActions.UserProfiles.PurgeAdmin,
            UAuthActions.UserIdentifiers.PurgeAdmin
        ];

        foreach (var action in actions)
        {
            var result = await policy.DecideAsync(Contexts.Create(action, LabDatabase.OwnerA, LabDatabase.MemberA), ct);

            Assert.True(result.IsDenied);
            Assert.Equal(expectedReason, result.DenyReason);
        }

        Assert.Equal(before, await db.SnapshotAsync());
    }
}
