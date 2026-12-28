using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Infrastructure;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Users;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace CodeBeam.UltimateAuth.Tests.Unit.Helpers;

public sealed class TestAuthRuntimeTests
{
    [Fact]
    public async Task DisposesOwnedServicesInOrderAndLeavesCallerOwnedInstanceAlive()
    {
        var disposals = new List<string>();
        await using var external = new DisposalProbe(disposals, "external");

        var runtime = await TestAuthRuntime.CreateAsync(configureServices: services =>
        {
            services.AddScoped(_ => new DisposalProbe(disposals, "scope"));
            services.AddSingleton(_ => new RootProbe(disposals));
            services.AddKeyedSingleton("external", external);
        });

        await using (runtime)
        {
            await using (var scope = runtime.CreateAsyncScope())
            {
                var scoped = scope.ServiceProvider.GetRequiredService<DisposalProbe>();
                Assert.Same(scoped, scope.ServiceProvider.GetRequiredService<DisposalProbe>());
                _ = scope.ServiceProvider.GetRequiredService<RootProbe>();
                Assert.Same(external, scope.ServiceProvider.GetRequiredKeyedService<DisposalProbe>("external"));
                Assert.Empty(disposals);
            }

            Assert.Equal(new[] { "scope" }, disposals);
        }

        await runtime.DisposeAsync();
        Assert.Equal(new[] { "scope", "root" }, disposals);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task InitializationFailureDisposesScopeAndRootAndPreservesException(bool failDuringSeed)
    {
        var disposals = new List<string>();
        var failure = new InvalidOperationException("Injected initialization failure");
        var scopeDisposalFailure = new InvalidOperationException("Injected scope disposal failure");

        var actual = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            TestAuthRuntime.CreateAsync(configureServices: services =>
            {
                services.AddScoped(_ => new DisposalProbe(disposals, "scope", scopeDisposalFailure));
                services.AddSingleton(_ => new RootProbe(disposals));

                services.RemoveAll<SeedRunner>();
                if (failDuringSeed)
                {
                    services.AddScoped<SeedRunner>();
                    services.AddScoped<ISeedContributor>(sp =>
                    {
                        _ = sp.GetRequiredService<DisposalProbe>();
                        _ = sp.GetRequiredService<RootProbe>();
                        return new FailingSeedContributor(failure);
                    });
                }
                else
                {
                    services.AddScoped<SeedRunner>(sp =>
                    {
                        _ = sp.GetRequiredService<DisposalProbe>();
                        _ = sp.GetRequiredService<RootProbe>();
                        throw failure;
                    });
                }
            }));

        Assert.Same(failure, actual);
        Assert.Same(scopeDisposalFailure, actual.Data["SeedScopeDisposal"]);
        Assert.Equal(new[] { "scope", "root" }, disposals);
    }

    [Fact]
    public async Task ConfigurationFailureDisposesProviderAndPreservesException()
    {
        var disposals = new List<string>();
        var failure = new InvalidOperationException("Injected options failure");

        var actual = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            TestAuthRuntime.CreateAsync(configureServices: services =>
            {
                services.AddSingleton(_ => new RootProbe(disposals));
                services.AddOptions<UAuthServerOptions>()
                    .Configure<RootProbe>((_, _) => throw failure);
            }));

        Assert.Same(failure, actual);
        Assert.Equal(new[] { "root" }, disposals);
    }

    [Fact]
    public async Task RejectsSingletonThatDependsOnScopedServiceAtBuild()
    {
        var failure = await Assert.ThrowsAsync<AggregateException>(() =>
            TestAuthRuntime.CreateAsync(configureServices: services =>
            {
                services.AddScoped(_ => new DisposalProbe([], "scope"));
                services.AddSingleton<InvalidSingleton>();
            }));

        Assert.Contains(failure.InnerExceptions, exception =>
            exception.Message.Contains(nameof(DisposalProbe), StringComparison.Ordinal) &&
            exception.Message.Contains(nameof(InvalidSingleton), StringComparison.Ordinal));
    }

    [Fact]
    public async Task IndependentRuntimesHaveIndependentClocksAndStores()
    {
        await using var first = await TestAuthRuntime.CreateAsync();
        await using var second = await TestAuthRuntime.CreateAsync();

        var secondNow = second.Clock.UtcNow;
        first.Clock.Advance(TimeSpan.FromMinutes(1));

        Assert.Equal(secondNow, second.Clock.UtcNow);

        var ct = TestContext.Current.CancellationToken;
        var user = await first.CreateLoginUserAsync(identifier: "runtime-only", ct: ct);
        await using var firstScope = first.CreateAsyncScope();
        await using var secondScope = second.CreateAsyncScope();
        var firstResolver = firstScope.ServiceProvider.GetRequiredService<ILoginIdentifierResolver>();
        var secondResolver = secondScope.ServiceProvider.GetRequiredService<ILoginIdentifierResolver>();

        var firstResult = await firstResolver.ResolveAsync(TenantKeys.Single, user.Identifier, ct);
        var secondResult = await secondResolver.ResolveAsync(TenantKeys.Single, user.Identifier, ct);

        Assert.Equal(user.UserKey, firstResult?.UserKey);
        Assert.Null(secondResult?.UserKey);
    }

    private class DisposalProbe(List<string> disposals, string name, Exception? failure = null) : IAsyncDisposable
    {
        public ValueTask DisposeAsync()
        {
            disposals.Add(name);
            return failure is null ? ValueTask.CompletedTask : ValueTask.FromException(failure);
        }
    }

    private sealed class RootProbe(List<string> disposals) : DisposalProbe(disposals, "root");

    private sealed class InvalidSingleton(DisposalProbe dependency)
    {
        public DisposalProbe Dependency { get; } = dependency;
    }

    private sealed class FailingSeedContributor(Exception failure) : ISeedContributor
    {
        public int Order => int.MinValue;

        public Task SeedAsync(TenantKey tenant, CancellationToken ct = default)
            => Task.FromException(failure);
    }
}
