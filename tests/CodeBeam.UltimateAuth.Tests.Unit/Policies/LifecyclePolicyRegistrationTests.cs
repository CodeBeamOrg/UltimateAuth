using AwesomeAssertions;
using CodeBeam.UltimateAuth.Authorization.Policies;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Policies;
using CodeBeam.UltimateAuth.Policies.Defaults;
using CodeBeam.UltimateAuth.Policies.Registry;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using CodeBeam.UltimateAuth.Tests.Unit.Server;
using Microsoft.Extensions.DependencyInjection;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit.Policies;

public sealed class LifecyclePolicyRegistrationTests
{
    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public void ServerLifecycleAction_ResolvesDefaultSecurityPolicies(string action)
    {
        using var services = CreateServices();

        var compiled = CreateCompiledSet();

        var context = CreateContext(action);

        var policies = compiled.Resolve(context, services);

        policies.Should().ContainSingle(
            x => x is RequireAuthenticatedPolicy);

        policies.Should().ContainSingle(
            x => x is DenyCrossTenantPolicy);

        policies.Should().ContainSingle(
            x => x is RequireActiveUserPolicy);

        policies.Should().NotContain(
            x => x is RequireSystemPolicy);
    }

    [Theory]
    [MemberData(nameof(AdminLifecycleActions))]
    public void ServerAdminLifecycleAction_ResolvesPermissionPolicy(string action)
    {
        using var services = CreateServices();

        var compiled = CreateCompiledSet();

        var policies = compiled.Resolve(
            CreateContext(action),
            services);

        policies.Should().ContainSingle(
            x => x is MustHavePermissionPolicy);

        policies.Should().NotContain(
            x => x is RequireSelfPolicy);
    }

    [Theory]
    [MemberData(nameof(SelfLifecycleActions))]
    public void ServerSelfRestore_ResolvesSelfPolicyWithoutAdminPermission(string action)
    {
        using var services = CreateServices();

        var compiled = CreateCompiledSet();

        var policies = compiled.Resolve(
            CreateContext(action),
            services);

        policies.Should().ContainSingle(
            x => x is RequireSelfPolicy);

        policies.Should().NotContain(
            x => x is MustHavePermissionPolicy);

        policies.Should().NotContain(
            x => x is DenyAdminSelfModificationPolicy);
    }

    [Theory]
    [MemberData(nameof(LifecycleAccessPipelineTests.AdminUserLifecycleActions), MemberType = typeof(LifecycleAccessPipelineTests))]
    public void ServerAdminUserLifecycleAction_ResolvesSelfModificationProtection(string action)
    {
        using var services = CreateServices();

        var compiled = CreateCompiledSet();

        var policies = compiled.Resolve(
            CreateContext(action),
            services);

        policies.Should().ContainSingle(x => x is DenyAdminSelfModificationPolicy);
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public void ResourceLifecycleAction_ResolvesWithoutUserRuntimeProvider(string action)
    {
        using var services = new ServiceCollection()
            .BuildServiceProvider();

        var compiled = CreateCompiledSet(resource: true);

        var policies = compiled.Resolve(
            CreateContext(action),
            services);

        policies.Should().ContainSingle(
            x => x is RequireAuthenticatedPolicy);

        policies.Should().ContainSingle(
            x => x is DenyCrossTenantPolicy);

        policies.Should().NotContain(
            x => x is RequireActiveUserPolicy);
    }

    [Theory]
    [MemberData(nameof(AdminLifecycleActions))]
    public void ResourceAdminLifecycleAction_ResolvesPermissionPolicy(string action)
    {
        using var services = new ServiceCollection()
            .BuildServiceProvider();

        var compiled = CreateCompiledSet(resource: true);

        var policies = compiled.Resolve(
            CreateContext(action),
            services);

        policies.Should().ContainSingle(
            x => x is MustHavePermissionPolicy);

        policies.Should().NotContain(
            x => x is RequireSelfPolicy);
    }

    [Theory]
    [MemberData(nameof(SelfLifecycleActions))]
    public void ResourceSelfRestore_ResolvesSelfPolicy(string action)
    {
        using var services = new ServiceCollection()
            .BuildServiceProvider();

        var compiled = CreateCompiledSet(resource: true);

        var policies = compiled.Resolve(
            CreateContext(action),
            services);

        policies.Should().ContainSingle(
            x => x is RequireSelfPolicy);

        policies.Should().NotContain(
            x => x is MustHavePermissionPolicy);
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public void CustomPolicy_DoesNotReplaceDefaultLifecyclePolicies(string action)
    {
        using var services = CreateServices();

        var context = CreateContext(action);

        var baseline = CreateCompiledSet()
            .Resolve(context, services);

        var custom = new CustomPolicy();

        var compiled = CreateCompiledSet(
            configure: registry =>
            {
                registry.Add(action, _ => custom);
            });

        var policies = compiled.Resolve(
            context,
            services);

        policies.Should().HaveCount(baseline.Count + 1);

        policies.Should().ContainSingle(
            x => ReferenceEquals(x, custom));

        policies
            .Where(x => !ReferenceEquals(x, custom))
            .Select(x => x.GetType())
            .Should()
            .Equal(baseline.Select(x => x.GetType()));
    }

    [Fact]
    public void CustomPurgePolicy_DoesNotApplyToRestoreAction()
    {
        using var services = CreateServices();

        var custom = new CustomPolicy(allow: false);

        var compiled = CreateCompiledSet(
            configure: registry =>
            {
                registry.Add(
                    UAuthActions.Users.PurgeAdmin,
                    _ => custom);
            });

        var purgePolicies = compiled.Resolve(
            CreateContext(UAuthActions.Users.PurgeAdmin),
            services);

        var restorePolicies = compiled.Resolve(
            CreateContext(UAuthActions.Users.RestoreAdmin),
            services);

        purgePolicies.Should().Contain(custom);

        restorePolicies.Should().NotContain(custom);

        restorePolicies.Should().ContainSingle(
            x => x is MustHavePermissionPolicy);
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public void NonApplicableCustomPolicy_PreservesDefaultPolicies(string action)
    {
        using var services = CreateServices();

        var context = CreateContext(action);

        var baseline = CreateCompiledSet()
            .Resolve(context, services);

        var custom = new CustomPolicy(
            allow: false,
            applies: false);

        var compiled = CreateCompiledSet(
            configure: registry =>
            {
                registry.Add(action, _ => custom);
            });

        var policies = compiled.Resolve(
            context,
            services);

        policies.Should().NotContain(custom);

        policies
            .Select(x => x.GetType())
            .Should()
            .Equal(baseline.Select(x => x.GetType()));
    }

    [Theory]
    [MemberData(nameof(AllLifecycleActions))]
    public void GlobalAndSpecificPolicies_AreResolvedTogether(string action)
    {
        using var services = CreateServices();

        var global = new CustomPolicy();
        var specific = new CustomPolicy(allow: false);

        var compiled = CreateCompiledSet(
            configure: registry =>
            {
                registry.Add("", _ => global);
                registry.Add(action, _ => specific);
            });

        var policies = compiled.Resolve(
            CreateContext(action),
            services);

        policies.Should().ContainInOrder(
            global,
            specific);

        policies.Should().ContainSingle(
            x => x is RequireAuthenticatedPolicy);

        policies.Should().ContainSingle(
            x => x is RequireActiveUserPolicy);

        policies.Should().ContainSingle(
            x => x is DenyCrossTenantPolicy);
    }

    public static TheoryData<string> AllLifecycleActions =>
        LifecycleAccessPipelineTests.AllLifecycleActions;

    public static TheoryData<string> AdminLifecycleActions =>
        LifecycleAccessPipelineTests.AdminLifecycleActions;

    public static TheoryData<string> SelfLifecycleActions =>
        LifecycleAccessPipelineTests.SelfLifecycleActions;

    private static AccessContext CreateContext(string action)
    {
        var actor = UserKey.New();

        if (action.EndsWith(".self", StringComparison.Ordinal))
        {
            return TestAccessContext.ForUser(actor, action);
        }

        if (action.StartsWith(
            "authorization.roles.",
            StringComparison.Ordinal))
        {
            return TestAccessContext.ForUser(actor, action);
        }

        return TestAccessContext.ForTargetUser(
            actor,
            UserKey.New(),
            action);
    }

    private static ServiceProvider CreateServices()
    {
        var runtime = new Mock<IUserRuntimeStateProvider>(
            MockBehavior.Strict);

        return new ServiceCollection()
            .AddSingleton(runtime.Object)
            .BuildServiceProvider();
    }

    private static CompiledAccessPolicySet CreateCompiledSet(bool resource = false, Action<AccessPolicyRegistry>? configure = null)
    {
        var registry = new AccessPolicyRegistry();

        if (resource)
        {
            DefaultPolicySet.RegisterResource(registry);
        }
        else
        {
            DefaultPolicySet.RegisterServer(registry);
        }

        configure?.Invoke(registry);

        return registry.Build();
    }

    private sealed class CustomPolicy(bool allow = true, bool applies = true) : IAccessPolicy
    {
        public bool AppliesTo(AccessContext context)
            => applies;

        public ValueTask<AccessDecision> DecideAsync(
            AccessContext context,
            CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();

            return ValueTask.FromResult(
                allow
                    ? AccessDecision.Allow()
                    : AccessDecision.Deny("custom_policy_denied"));
        }
    }
}
