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
using CodeBeam.UltimateAuth.Policies.Defaults;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using CodeBeam.UltimateAuth.Tests.Unit.Server;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit.Policies;

public sealed class LifecyclePolicyDependencyInjectionTests
{
    [Fact]
    public void ServerPolicyServices_HaveExpectedLifetimes()
    {
        var context = CreateContext(
            UAuthActions.Users.PurgeAdmin);

        using var services = CreateServerProvider(context);

        using var firstScope = services.CreateScope();
        using var secondScope = services.CreateScope();

        var first = firstScope.ServiceProvider;
        var second = secondScope.ServiceProvider;

        var firstProvider =
            first.GetRequiredService<IAccessPolicyProvider>();

        var secondProvider =
            second.GetRequiredService<IAccessPolicyProvider>();

        firstProvider.Should().BeSameAs(
            first.GetRequiredService<IAccessPolicyProvider>());

        firstProvider.Should().NotBeSameAs(secondProvider);

        var firstAuthority =
            first.GetRequiredService<IAccessAuthority>();

        var secondAuthority =
            second.GetRequiredService<IAccessAuthority>();

        firstAuthority.Should().BeSameAs(
            first.GetRequiredService<IAccessAuthority>());

        firstAuthority.Should().NotBeSameAs(secondAuthority);

        var firstOrchestrator =
            first.GetRequiredService<IAccessOrchestrator>();

        var secondOrchestrator =
            second.GetRequiredService<IAccessOrchestrator>();

        firstOrchestrator.Should().BeSameAs(
            first.GetRequiredService<IAccessOrchestrator>());

        firstOrchestrator.Should().NotBeSameAs(secondOrchestrator);

        first.GetRequiredService<CompiledAccessPolicySet>()
            .Should().BeSameAs(
                second.GetRequiredService<CompiledAccessPolicySet>());
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public void ServerPolicyProvider_ResolvesLifecycleSecurityPolicies(
    string action)
    {
        var context = CreateContext(action);

        using var services = CreateServerProvider(context);
        using var scope = services.CreateScope();

        var provider = scope.ServiceProvider
            .GetRequiredService<IAccessPolicyProvider>();

        var policies = provider.GetPolicies(context);

        policies.Should().ContainSingle(
            x => x is RequireAuthenticatedPolicy);

        policies.Should().ContainSingle(
            x => x is DenyCrossTenantPolicy);

        policies.Should().ContainSingle(
            x => x is RequireActiveUserPolicy);

        if (action.EndsWith(".admin", StringComparison.Ordinal))
        {
            policies.Should().ContainSingle(
                x => x is MustHavePermissionPolicy);

            policies.Should().NotContain(
                x => x is RequireSelfPolicy);
        }
        else
        {
            policies.Should().ContainSingle(
                x => x is RequireSelfPolicy);

            policies.Should().NotContain(
                x => x is MustHavePermissionPolicy);
        }
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public void ResourcePolicyProvider_ResolvesWithoutUserRuntimeProvider(
    string action)
    {
        var context = CreateContext(action);

        using var services = CreateServices(resource: true)
            .BuildServiceProvider(
                new ServiceProviderOptions
                {
                    ValidateScopes = true
                });

        using var scope = services.CreateScope();

        var provider = scope.ServiceProvider
            .GetRequiredService<IAccessPolicyProvider>();

        var policies = provider.GetPolicies(context);

        policies.Should().ContainSingle(
            x => x is RequireAuthenticatedPolicy);

        policies.Should().ContainSingle(
            x => x is DenyCrossTenantPolicy);

        policies.Should().NotContain(
            x => x is RequireActiveUserPolicy);

        if (action.EndsWith(".admin", StringComparison.Ordinal))
        {
            policies.Should().ContainSingle(
                x => x is MustHavePermissionPolicy);
        }
        else
        {
            policies.Should().ContainSingle(
                x => x is RequireSelfPolicy);
        }
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public async Task ServerLifecycleAction_WhenAuthorized_ExecutesCommand(string action)
    {
        var context = CreateContext(action: action);

        using var services = CreateServerProvider(context);
        using var scope = services.CreateScope();

        var orchestrator = scope.ServiceProvider
            .GetRequiredService<IAccessOrchestrator>();

        var executions = 0;

        var command = new AccessCommand(_ =>
        {
            executions++;
            return Task.CompletedTask;
        });

        await orchestrator.ExecuteAsync(
            context,
            command,
            TestContext.Current.CancellationToken);

        executions.Should().Be(1);
    }

    [Theory]
    [MemberData(nameof(AdminLifecycleActions))]
    public async Task ServerLifecycleAction_WhenPermissionMissing_DeniesCommand(
    string action)
    {
        var context = CreateContext(action);

        using var services = CreateServerProvider(
            context,
            grantPermission: false);

        using var scope = services.CreateScope();

        var orchestrator = scope.ServiceProvider
            .GetRequiredService<IAccessOrchestrator>();

        var executions = 0;

        var command = new AccessCommand(_ =>
        {
            executions++;
            return Task.CompletedTask;
        });

        var act = () => orchestrator.ExecuteAsync(
            context,
            command,
            TestContext.Current.CancellationToken);

        await act.Should()
            .ThrowAsync<UAuthAuthorizationException>()
            .WithMessage("*missing_permission*");

        executions.Should().Be(0);
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public async Task ServerLifecycleAction_WhenActorDeleted_CustomAllowCannotBypass(
    string action)
    {
        var context = CreateContext(action);

        var customPolicy = new CustomLifecyclePolicy(
            allow: true);

        using var services = CreateServerProvider(
            context,
            actorDeleted: true,
            customPolicy: customPolicy);

        using var scope = services.CreateScope();

        var orchestrator = scope.ServiceProvider
            .GetRequiredService<IAccessOrchestrator>();

        var executions = 0;

        var command = new AccessCommand(_ =>
        {
            executions++;
            return Task.CompletedTask;
        });

        var act = () => orchestrator.ExecuteAsync(
            context,
            command,
            TestContext.Current.CancellationToken);

        await act.Should()
            .ThrowAsync<UAuthAuthorizationException>()
            .WithMessage("*user_not_found*");

        customPolicy.ExecutionCount.Should().Be(1);

        executions.Should().Be(0);
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public async Task ServerLifecycleAction_WhenCustomPolicyDenies_CommandIsNotExecuted(
    string action)
    {
        var context = CreateContext(action);

        var customPolicy = new CustomLifecyclePolicy(
            allow: false);

        using var services = CreateServerProvider(
            context,
            customPolicy: customPolicy);

        using var scope = services.CreateScope();

        var orchestrator = scope.ServiceProvider
            .GetRequiredService<IAccessOrchestrator>();

        var executions = 0;

        var command = new AccessCommand(_ =>
        {
            executions++;
            return Task.CompletedTask;
        });

        var act = () => orchestrator.ExecuteAsync(
            context,
            command,
            TestContext.Current.CancellationToken);

        await act.Should()
            .ThrowAsync<UAuthAuthorizationException>()
            .WithMessage("*custom_lifecycle_denied*");

        customPolicy.ExecutionCount.Should().Be(1);

        executions.Should().Be(0);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void PolicyRegistration_WhenRegisteredTwice_Throws(
    bool firstResource,
    bool secondResource)
    {
        var services = CreateServices(
            resource: firstResource);

        Action act = () =>
        {
            if (secondResource)
                services.AddUltimateAuthResourceApi();
            else
                services.AddUltimateAuthServer();
        };

        act.Should()
            .Throw<InvalidOperationException>()
            .WithMessage("UltimateAuth policies already registered.");
    }


    public static TheoryData<string> AllLifecycleActions =>
        LifecycleAccessPipelineTests.AllLifecycleActions;

    public static TheoryData<string> AdminLifecycleActions =>
        LifecycleAccessPipelineTests.AdminLifecycleActions;

    private static AccessContext CreateContext(string action)
    {
        var actor = UserKey.New();

        UserKey? target;

        if (action.StartsWith(
            "authorization.roles.",
            StringComparison.Ordinal))
        {
            target = null;
        }
        else if (action.EndsWith(
            ".self",
            StringComparison.Ordinal))
        {
            target = actor;
        }
        else
        {
            target = UserKey.New();
        }

        return new AccessContext(
            actorUserKey: actor,
            actorTenant: TenantKey.Single,
            isAuthenticated: true,
            isSystemActor: false,
            actorChainId: null,
            actorRoles: [],
            resource: action.Split('.')[0],
            targetUserKey: target,
            resourceTenant: TenantKey.Single,
            action: action,
            applicationProfile: UAuthApplicationProfile.NotSpecified,
            attributes: EmptyAttributes.Instance);
    }

    private static ServiceCollection CreateServices(
        bool resource = false)
    {
        var services = new ServiceCollection();

        services.AddLogging();

        services.AddSingleton<IConfiguration>(
            new ConfigurationBuilder().Build());

        if (resource)
            services.AddUltimateAuthResourceApi();
        else
            services.AddUltimateAuthServer();

        return services;
    }

    private static ServiceProvider CreateServerProvider(
        AccessContext context,
        bool grantPermission = true,
        bool actorDeleted = false,
        IAccessPolicy? customPolicy = null)
    {
        var services = CreateServices();

        var runtime = new Mock<IUserRuntimeStateProvider>(
            MockBehavior.Strict);

        var permissions = new Mock<IUserPermissionStore>(
            MockBehavior.Strict);

        var actor = context.ActorUserKey!.Value;

        runtime
            .Setup(x => x.GetAsync(
                context.ActorTenant,
                actor,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UserRuntimeRecord
            {
                UserKey = actor,
                Exists = true,
                IsDeleted = actorDeleted,
                IsActive = !actorDeleted,
                CanAuthenticate = !actorDeleted,
                SecurityVersion = 0
            });

        IReadOnlyCollection<Permission> grantedPermissions =
            grantPermission
                ? new[] { Permission.From(context.Action) }
                : Array.Empty<Permission>();

        permissions
            .Setup(x => x.GetPermissionsAsync(
                context.ResourceTenant,
                actor,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(grantedPermissions);

        services.AddScoped<IUserRuntimeStateProvider>(
            _ => runtime.Object);

        services.AddScoped<IUserPermissionStore>(
            _ => permissions.Object);

        if (customPolicy is not null)
        {
            services.AddScoped<IAccessPolicy>(
                _ => customPolicy);
        }

        return services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateScopes = true
            });
    }

    private sealed class CustomLifecyclePolicy(bool allow) : IAccessPolicy
    {
        public int ExecutionCount { get; private set; }

        public bool AppliesTo(AccessContext context)
            => true;

        public ValueTask<AccessDecision> DecideAsync(
            AccessContext context,
            CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();

            ExecutionCount++;

            return ValueTask.FromResult(
                allow
                    ? AccessDecision.Allow()
                    : AccessDecision.Deny(
                        "custom_lifecycle_denied"));
        }
    }
}
