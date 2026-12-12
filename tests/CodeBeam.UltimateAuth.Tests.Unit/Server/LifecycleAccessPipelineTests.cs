using AwesomeAssertions;
using CodeBeam.UltimateAuth.Authorization;
using CodeBeam.UltimateAuth.Authorization.Contracts;
using CodeBeam.UltimateAuth.Authorization.Policies;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Policies;
using CodeBeam.UltimateAuth.Policies.Abstractions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class LifecycleAccessPipelineTests
{
    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public async Task LifecycleAction_WhenAnonymous_DeniesExecution(string action)
    {
        var context = CreateContext(
            action,
            actor: null,
            target: null,
            authenticated: false);

        var f = CreateFixture(context);

        await AssertDeniedAsync(
            f,
            context,
            "unauthenticated");

        f.Runtime.VerifyNoOtherCalls();
        f.PermissionStore.VerifyNoOtherCalls();
    }

    [Theory]
    [MemberData(nameof(AdminLifecycleActions))]
    public async Task AdminLifecycleAction_WhenPermissionMissing_DeniesExecution(string action)
    {
        var actor = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            CreateTarget(action, actor));

        var f = CreateFixture(
            context,
            permissions: Array.Empty<Permission>());

        await AssertDeniedAsync(
            f,
            context,
            "missing_permission");
    }

    [Theory]
    [MemberData(nameof(AdminLifecycleActions))]
    public async Task AdminLifecycleAction_WhenExactPermissionGranted_AllowsExecution(string action)
    {
        var actor = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            CreateTarget(action, actor));

        var f = CreateFixture(
            context,
            permissions:
            [
                Permission.From(action)
            ]);

        await AssertAllowedAsync(f, context);

        f.Runtime.Verify(
            x => x.GetAsync(
                context.ActorTenant,
                actor,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.PermissionStore.Verify(
            x => x.GetPermissionsAsync(
                context.ResourceTenant,
                actor,
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Theory]
    [MemberData(nameof(AdminLifecycleActions))]
    public async Task AdminLifecycleAction_WhenOnlyDeletePermissionGranted_DeniesExecution(string action)
    {
        var actor = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            CreateTarget(action, actor));

        var deleteAction = action
            .Replace(".restore.", ".delete.")
            .Replace(".purge.", ".delete.");

        var f = CreateFixture(
            context,
            permissions:
            [
                Permission.From(deleteAction)
            ]);

        await AssertDeniedAsync(
            f,
            context,
            "missing_permission");
    }

    [Theory]
    [InlineData(UAuthActions.Users.PurgeAdmin)]
    [InlineData(UAuthActions.UserProfiles.PurgeAdmin)]
    [InlineData(UAuthActions.UserIdentifiers.PurgeAdmin)]
    [InlineData(UAuthActions.Credentials.PurgeAdmin)]
    [InlineData(UAuthActions.Authorization.Roles.PurgeAdmin)]
    public async Task PurgeAction_WhenOnlyRestorePermissionGranted_DeniesExecution(string action)
    {
        var actor = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            CreateTarget(action, actor));

        var restoreAction = action.Replace(
            ".purge.",
            ".restore.");

        var f = CreateFixture(
            context,
            permissions:
            [
                Permission.From(restoreAction)
            ]);

        await AssertDeniedAsync(
            f,
            context,
            "missing_permission");
    }

    [Theory]
    [InlineData(
    UAuthActions.Users.RestoreAdmin,
    UAuthActions.Users.Wildcard)]
    [InlineData(
    UAuthActions.Users.PurgeAdmin,
    UAuthActions.Users.Wildcard)]
    [InlineData(
    UAuthActions.UserProfiles.RestoreAdmin,
    UAuthActions.UserProfiles.Wildcard)]
    [InlineData(
    UAuthActions.UserProfiles.PurgeAdmin,
    UAuthActions.UserProfiles.Wildcard)]
    [InlineData(
    UAuthActions.UserIdentifiers.RestoreAdmin,
    UAuthActions.UserIdentifiers.Wildcard)]
    [InlineData(
    UAuthActions.UserIdentifiers.PurgeAdmin,
    UAuthActions.UserIdentifiers.Wildcard)]
    [InlineData(
    UAuthActions.Credentials.RestoreAdmin,
    UAuthActions.Credentials.Wildcard)]
    [InlineData(
    UAuthActions.Credentials.PurgeAdmin,
    UAuthActions.Credentials.Wildcard)]
    [InlineData(
    UAuthActions.Authorization.Roles.RestoreAdmin,
    UAuthActions.Authorization.Wildcard)]
    [InlineData(
    UAuthActions.Authorization.Roles.PurgeAdmin,
    UAuthActions.Authorization.Wildcard)]
    public async Task AdminLifecycleAction_WhenMatchingWildcardGranted_AllowsExecution(string action, string wildcard)
    {
        var actor = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            CreateTarget(action, actor));

        var f = CreateFixture(
            context,
            permissions:
            [
                Permission.From(wildcard)
            ]);

        await AssertAllowedAsync(f, context);
    }

    [Theory]
    [MemberData(nameof(AdminUserLifecycleActions))]
    public async Task AdminLifecycleAction_WhenActorIsTarget_DeniesExecution(string action)
    {
        var actor = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            target: actor);

        var f = CreateFixture(
            context,
            permissions:
            [
                Permission.From(action)
            ]);

        await AssertDeniedAsync(
            f,
            context,
            "admin_cannot_modify_own_account");
    }

    [Theory]
    [MemberData(nameof(SelfLifecycleActions))]
    public async Task SelfRestore_WhenActorIsTarget_AllowsWithoutAdminPermission(string action)
    {
        var actor = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            target: actor);

        var f = CreateFixture(
            context,
            permissions: Array.Empty<Permission>());

        await AssertAllowedAsync(f, context);
    }

    [Theory]
    [MemberData(nameof(SelfLifecycleActions))]
    public async Task SelfRestore_WhenActorIsNotTarget_DeniesExecution(string action)
    {
        var actor = UserKey.New();
        var target = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            target);

        var f = CreateFixture(
            context,
            permissions:
            [
                Permission.From(UAuthActions.Users.Wildcard)
            ]);

        await AssertDeniedAsync(
            f,
            context,
            "not_self");
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public async Task LifecycleAction_WhenActorDeleted_DeniesExecution(string action)
    {
        var actor = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            CreateTarget(action, actor));

        var f = CreateFixture(
            context,
            permissions:
            [
                Permission.From(action)
            ],
            actorExists: true,
            actorDeleted: true,
            actorActive: false);

        await AssertDeniedAsync(
            f,
            context,
            "user_not_found");
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public async Task LifecycleAction_WhenActorDeletedButMarkedActive_DeniesExecution(string action)
    {
        var actor = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            CreateTarget(action, actor));

        var f = CreateFixture(
            context,
            permissions:
            [
                Permission.From(action)
            ],
            actorExists: true,
            actorDeleted: true,
            actorActive: true);

        await AssertDeniedAsync(
            f,
            context,
            "user_not_found");
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public async Task LifecycleAction_WhenActorNoLongerExists_DeniesExecution(string action)
    {
        var actor = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            CreateTarget(action, actor));

        var f = CreateFixture(
            context,
            permissions:
            [
                Permission.From(action)
            ],
            actorExists: false,
            actorDeleted: false,
            actorActive: false);

        await AssertDeniedAsync(
            f,
            context,
            "user_not_found");
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public async Task LifecycleAction_WhenActorRuntimeMissing_DeniesExecution(string action)
    {
        var actor = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            CreateTarget(action, actor));

        var f = CreateFixture(
            context,
            permissions:
            [
                Permission.From(action)
            ]);

        f.Runtime
            .Setup(x => x.GetAsync(
                context.ActorTenant,
                actor,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((UserRuntimeRecord?)null);

        await AssertDeniedAsync(
            f,
            context,
            "user_not_found");
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public async Task LifecycleAction_WhenActorInactive_DeniesExecution(string action)
    {
        var actor = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            CreateTarget(action, actor));

        var f = CreateFixture(
            context,
            permissions:
            [
                Permission.From(action)
            ],
            actorExists: true,
            actorDeleted: false,
            actorActive: false);

        await AssertDeniedAsync(
            f,
            context,
            "user_not_active");
    }

    [Theory]
    [InlineData(UAuthActions.Users.RestoreAdmin)]
    [InlineData(UAuthActions.Users.PurgeAdmin)]
    public async Task AccountLifecycleAction_WhenTargetDeletedButActorActive_AllowsExecution(string action)
    {
        var actor = UserKey.New();
        var target = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            target);

        var f = CreateFixture(
            context,
            permissions:
            [
                Permission.From(action)
            ]);

        f.Runtime
            .Setup(x => x.GetAsync(
                context.ResourceTenant,
                target,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UserRuntimeRecord
            {
                UserKey = target,
                Exists = true,
                IsDeleted = true,
                IsActive = false,
                CanAuthenticate = false,
                SecurityVersion = 5
            });

        await AssertAllowedAsync(f, context);

        f.Runtime.Verify(
            x => x.GetAsync(
                context.ActorTenant,
                actor,
                It.IsAny<CancellationToken>()),
            Times.Once);

        f.Runtime.Verify(
            x => x.GetAsync(
                context.ResourceTenant,
                target,
                It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public async Task LifecycleAction_WhenCrossTenant_DeniesExecution(string action)
    {
        var actor = UserKey.New();

        var actorTenant = TenantKey.FromExternal("tenant-a");
        var resourceTenant = TenantKey.FromExternal("tenant-b");

        var context = CreateContext(
            action,
            actor,
            CreateTarget(action, actor),
            actorTenant: actorTenant,
            resourceTenant: resourceTenant);

        var f = CreateFixture(
            context,
            permissions:
            [
                Permission.From(action)
            ]);

        await AssertDeniedAsync(
            f,
            context,
            "cross_tenant_access_denied");
    }

    [Theory]
    [MemberData(nameof(AdminLifecycleActions))]
    public async Task CustomAllow_WhenPermissionMissing_DoesNotBypassDefaultPolicy(string action)
    {
        var actor = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            CreateTarget(action, actor));

        var f = CreateFixture(
            context,
            permissions: Array.Empty<Permission>(),
            additionalPolicies:
            [
                new AdditionalLifecyclePolicy(allow: true)
            ]);

        await AssertDeniedAsync(
            f,
            context,
            "missing_permission");
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public async Task CustomAllow_WhenActorDeleted_DoesNotBypassDefaultPolicy(string action)
    {
        var actor = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            CreateTarget(action, actor));

        var f = CreateFixture(
            context,
            permissions:
            [
                Permission.From(action)
            ],
            actorDeleted: true,
            actorActive: false,
            additionalPolicies:
            [
                new AdditionalLifecyclePolicy(allow: true)
            ]);

        await AssertDeniedAsync(
            f,
            context,
            "user_not_found");
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public async Task CustomDeny_WhenDefaultPoliciesAllow_DeniesExecution(string action)
    {
        var actor = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            CreateTarget(action, actor));

        var f = CreateFixture(
            context,
            permissions:
            [
                Permission.From(action)
            ],
            additionalPolicies:
            [
                new AdditionalLifecyclePolicy(allow: false)
            ]);

        await AssertDeniedAsync(
            f,
            context,
            "additional_lifecycle_policy_denied");
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public async Task CustomAllow_WhenDefaultPoliciesAllow_ExecutesCommand(string action)
    {
        var actor = UserKey.New();

        var context = CreateContext(
            action,
            actor,
            CreateTarget(action, actor));

        var f = CreateFixture(
            context,
            permissions:
            [
                Permission.From(action)
            ],
            additionalPolicies:
            [
                new AdditionalLifecyclePolicy(allow: true),
            new AdditionalLifecyclePolicy(allow: true)
            ]);

        await AssertAllowedAsync(f, context);
    }


    public static TheoryData<string> AdminUserLifecycleActions => new()
    {
        UAuthActions.Users.RestoreAdmin,
        UAuthActions.Users.PurgeAdmin,

        UAuthActions.UserProfiles.RestoreAdmin,
        UAuthActions.UserProfiles.PurgeAdmin,

        UAuthActions.UserIdentifiers.RestoreAdmin,
        UAuthActions.UserIdentifiers.PurgeAdmin,

        UAuthActions.Credentials.RestoreAdmin,
        UAuthActions.Credentials.PurgeAdmin
    };

    public static TheoryData<string> AdminRoleLifecycleActions => new()
    {
        UAuthActions.Authorization.Roles.RestoreAdmin,
        UAuthActions.Authorization.Roles.PurgeAdmin
    };

    public static TheoryData<string> SelfLifecycleActions => new()
    {
        UAuthActions.UserProfiles.RestoreSelf,
        UAuthActions.UserIdentifiers.RestoreSelf
    };

    public static TheoryData<string> AdminLifecycleActions
    {
        get
        {
            var data = new TheoryData<string>();

            foreach (var action in AdminUserLifecycleActions)
                data.Add(action.Data);

            foreach (var action in AdminRoleLifecycleActions)
                data.Add(action.Data);

            return data;
        }
    }

    public static TheoryData<string> AllLifecycleActions
    {
        get
        {
            var data = new TheoryData<string>();

            foreach (var action in AdminLifecycleActions)
                data.Add(action.Data);

            foreach (var action in SelfLifecycleActions)
                data.Add(action.Data);

            return data;
        }
    }

    private static AccessContext CreateContext(
        string action,
        UserKey? actor,
        UserKey? target,
        bool authenticated = true,
        TenantKey? actorTenant = null,
        TenantKey? resourceTenant = null)
    {
        return new AccessContext(
            actorUserKey: actor,
            actorTenant: actorTenant ?? TenantKey.Single,
            isAuthenticated: authenticated,
            isSystemActor: false,
            actorChainId: null,
            actorRoles: Array.Empty<AccessActorRole>(),
            resource: action.Split('.')[0],
            targetUserKey: target,
            resourceTenant: resourceTenant ?? TenantKey.Single,
            action: action,
            applicationProfile: UAuthApplicationProfile.NotSpecified,
            attributes: EmptyAttributes.Instance);
    }

    private static UserKey? CreateTarget(
        string action,
        UserKey actor)
    {
        if (action.StartsWith(
            "authorization.roles.",
            StringComparison.Ordinal))
        {
            return null;
        }

        if (action.EndsWith(
            ".self",
            StringComparison.Ordinal))
        {
            return actor;
        }

        return UserKey.New();
    }

    private static Fixture CreateFixture(
        AccessContext context,
        IReadOnlyCollection<Permission>? permissions = null,
        bool actorExists = true,
        bool actorDeleted = false,
        bool actorActive = true,
        IReadOnlyCollection<IAccessPolicy>? additionalPolicies = null)
    {
        var runtime = new Mock<IUserRuntimeStateProvider>(
            MockBehavior.Strict);

        var permissionStore = new Mock<IUserPermissionStore>(
            MockBehavior.Strict);

        var provider = new Mock<IAccessPolicyProvider>(
            MockBehavior.Strict);

        if (context.ActorUserKey is { } actor)
        {
            runtime
                .Setup(x => x.GetAsync(
                    context.ActorTenant,
                    actor,
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(new UserRuntimeRecord
                {
                    UserKey = actor,
                    Exists = actorExists,
                    IsDeleted = actorDeleted,
                    IsActive = actorActive,
                    CanAuthenticate =
                        actorExists &&
                        !actorDeleted &&
                        actorActive,
                    SecurityVersion = 0
                });

            permissionStore
                .Setup(x => x.GetPermissionsAsync(
                    context.ResourceTenant,
                    actor,
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(
                    permissions ?? Array.Empty<Permission>());
        }

        provider
            .Setup(x => x.GetPolicies(
                It.IsAny<AccessContext>()))
            .Returns(
                additionalPolicies?.ToArray()
                ?? Array.Empty<IAccessPolicy>());

        IAccessPolicy[] policies =
        [
            new RequireAuthenticatedPolicy(),
            new DenyCrossTenantPolicy(),
            new RequireActiveUserPolicy(runtime.Object),
            new RequireSelfPolicy(),
            new RequireSystemPolicy(),
            new DenyAdminSelfModificationPolicy(),
            new MustHavePermissionPolicy()
        ];

        var authority = new UAuthAccessAuthority(
            Array.Empty<IAccessInvariant>(),
            policies);

        var orchestrator = new UAuthAccessOrchestrator(
            authority,
            provider.Object,
            permissionStore.Object);

        return new Fixture(
            orchestrator,
            runtime,
            permissionStore);
    }

    private sealed class AdditionalLifecyclePolicy(bool allow) : IAccessPolicy
    {
        public bool AppliesTo(AccessContext context)
            => true;

        public ValueTask<AccessDecision> DecideAsync(
            AccessContext context,
            CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();

            return ValueTask.FromResult(
                allow
                    ? AccessDecision.Allow()
                    : AccessDecision.Deny(
                        "additional_lifecycle_policy_denied"));
        }
    }

    private static async Task AssertAllowedAsync(
        Fixture f,
        AccessContext context)
    {
        var executions = 0;

        var command = new AccessCommand(_ =>
        {
            executions++;
            return Task.CompletedTask;
        });

        await f.Orchestrator.ExecuteAsync(
            context,
            command,
            TestContext.Current.CancellationToken);

        executions.Should().Be(1);
    }

    private static async Task AssertDeniedAsync(
        Fixture f,
        AccessContext context,
        string reason)
    {
        var executions = 0;

        var command = new AccessCommand(_ =>
        {
            executions++;
            return Task.CompletedTask;
        });

        var act = () => f.Orchestrator.ExecuteAsync(
            context,
            command,
            TestContext.Current.CancellationToken);

        await act.Should()
            .ThrowAsync<UAuthAuthorizationException>()
            .WithMessage($"*{reason}*");

        executions.Should().Be(0);
    }

    private sealed record Fixture(
        UAuthAccessOrchestrator Orchestrator,
        Mock<IUserRuntimeStateProvider> Runtime,
        Mock<IUserPermissionStore> PermissionStore);
}
