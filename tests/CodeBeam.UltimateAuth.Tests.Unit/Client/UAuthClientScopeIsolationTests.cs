using AwesomeAssertions;
using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Blazor.Extensions;
using CodeBeam.UltimateAuth.Client.Blazor.Infrastructure;
using CodeBeam.UltimateAuth.Client.Diagnostics;
using CodeBeam.UltimateAuth.Client.Events;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Options;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.JSInterop;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit.Client;

public class UAuthClientScopeIsolationTests
{
    private static ServiceCollection CreateServices()
    {
        var services = new ServiceCollection();

        services.AddLogging();

        services.AddSingleton<IConfiguration>(
            new ConfigurationBuilder().Build());

        services.AddScoped<IJSRuntime>(
            _ => Mock.Of<IJSRuntime>());

        services.AddScoped<NavigationManager>(
            _ => Mock.Of<NavigationManager>());

        services.AddUltimateAuthClientBlazor(options =>
        {
            options.ApplicationProfile =
                UAuthApplicationProfile.BlazorServer;

            options.AutoRefresh.Background = true;
            options.AutoRefresh.Reactive = true;
            options.AutoRefresh.Proactive = true;
            options.AutoRefresh.Interval =
                TimeSpan.FromMinutes(5);

            options.AutoRefresh.RefreshBeforeExpiration =
                TimeSpan.FromMinutes(1);
        });

        return services;
    }

    private static ServiceProvider CreateProvider(
        Action<IServiceCollection>? configure = null)
    {
        var services = CreateServices();

        configure?.Invoke(services);

        return services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateScopes = true,
                ValidateOnBuild = true
            });
    }

    private static AccessToken Token(
        string value,
        DateTimeOffset now,
        TimeSpan? lifetime = null)
    {
        return new AccessToken
        {
            Token = value,
            Format = TokenFormat.Jwt,
            ExpiresAt = now +
                (lifetime ?? TimeSpan.FromMinutes(10))
        };
    }

    [Theory]
    [InlineData(typeof(IUAuthTokenStore))]
    [InlineData(typeof(IUAuthRefreshCoordinator))]
    [InlineData(typeof(IUAuthRefreshExecutor))]
    [InlineData(typeof(UAuthRefreshSchedule))]
    [InlineData(typeof(IUAuthRequestRecovery))]
    [InlineData(typeof(IUAuthStateManager))]
    [InlineData(typeof(IUAuthClientEvents))]
    [InlineData(typeof(IUAuthClientBootstrapper))]
    [InlineData(typeof(IUAuthClient))]
    [InlineData(typeof(IUAuthRequestClient))]
    [InlineData(typeof(UAuthRequestClient))]
    [InlineData(typeof(IUAuthResourceRequestClient))]
    [InlineData(typeof(IUAuthRefreshTransport))]
    [InlineData(typeof(ISessionCoordinator))]
    [InlineData(typeof(UAuthClientDiagnostics))]
    [InlineData(typeof(AuthenticationStateProvider))]
    public void Authentication_Services_Should_Be_Scoped(
    Type serviceType)
    {
        var services = CreateServices();

        var registrations = services
            .Where(x => x.ServiceType == serviceType)
            .ToArray();

        registrations.Should().NotBeEmpty();

        registrations.Should().OnlyContain(
            x => x.Lifetime == ServiceLifetime.Scoped);
    }

    [Theory]
    [InlineData(typeof(IUAuthTokenStore))]
    [InlineData(typeof(IUAuthRefreshCoordinator))]
    [InlineData(typeof(IUAuthRefreshExecutor))]
    [InlineData(typeof(UAuthRefreshSchedule))]
    [InlineData(typeof(IUAuthRequestRecovery))]
    [InlineData(typeof(IUAuthStateManager))]
    [InlineData(typeof(IUAuthClientEvents))]
    [InlineData(typeof(IUAuthClientBootstrapper))]
    [InlineData(typeof(IUAuthClient))]
    [InlineData(typeof(IUAuthRequestClient))]
    [InlineData(typeof(UAuthRequestClient))]
    [InlineData(typeof(IUAuthResourceRequestClient))]
    [InlineData(typeof(IUAuthRefreshTransport))]
    [InlineData(typeof(ISessionCoordinator))]
    [InlineData(typeof(UAuthClientDiagnostics))]
    [InlineData(typeof(AuthenticationStateProvider))]
    public async Task Authentication_Services_Should_Be_Isolated_Per_Scope(Type serviceType)
    {
        await using var provider = CreateProvider();

        await using var scopeA =
            provider.CreateAsyncScope();

        await using var scopeB =
            provider.CreateAsyncScope();

        var firstA = scopeA.ServiceProvider
            .GetRequiredService(serviceType);

        var secondA = scopeA.ServiceProvider
            .GetRequiredService(serviceType);

        var firstB = scopeB.ServiceProvider
            .GetRequiredService(serviceType);

        var secondB = scopeB.ServiceProvider
            .GetRequiredService(serviceType);

        firstA.Should().BeSameAs(secondA);

        firstB.Should().BeSameAs(secondB);

        firstA.Should().NotBeSameAs(firstB);
    }

    [Fact]
    public async Task Client_Service_Graph_Should_Pass_Scope_Validation()
    {
        await using var provider = CreateProvider();
        provider.Should().NotBeNull();
    }

    [Theory]
    [InlineData(typeof(IUAuthTokenStore))]
    [InlineData(typeof(IUAuthRefreshCoordinator))]
    [InlineData(typeof(IUAuthRefreshExecutor))]
    [InlineData(typeof(IUAuthStateManager))]
    [InlineData(typeof(ISessionCoordinator))]
    public async Task Authentication_Services_Should_Not_Resolve_From_Root(Type serviceType)
    {
        await using var provider = CreateProvider();

        Action act = () => provider.GetRequiredService(serviceType);

        act.Should().Throw<InvalidOperationException>();
    }

    [Fact]
    public async Task Authentication_In_One_Scope_Should_Not_Affect_Another()
    {
        await using var provider = CreateProvider();

        await using var scopeA =
            provider.CreateAsyncScope();

        await using var scopeB =
            provider.CreateAsyncScope();

        var storeA = scopeA.ServiceProvider
            .GetRequiredService<IUAuthTokenStore>();

        var storeB = scopeB.ServiceProvider
            .GetRequiredService<IUAuthTokenStore>();

        var clock = provider
            .GetRequiredService<IClock>();

        var initialB = storeB.Capture();

        storeA.Replace(Token(
            "alice-token",
            clock.UtcNow));

        storeA.Capture().Token!.Token
            .Should().Be("alice-token");

        storeB.Capture().Should().Be(initialB);

        storeB.Capture().Token.Should().BeNull();
    }

    [Fact]
    public async Task Token_Rotation_Should_Be_Isolated_Per_Scope()
    {
        await using var provider = CreateProvider();

        await using var scopeA =
            provider.CreateAsyncScope();

        await using var scopeB =
            provider.CreateAsyncScope();

        var storeA = scopeA.ServiceProvider
            .GetRequiredService<IUAuthTokenStore>();

        var storeB = scopeB.ServiceProvider
            .GetRequiredService<IUAuthTokenStore>();

        var clock = provider
            .GetRequiredService<IClock>();

        storeA.Replace(Token(
            "alice-token",
            clock.UtcNow));

        storeB.Replace(Token(
            "bob-token",
            clock.UtcNow));

        var expectedA = storeA.Capture();

        var expectedB = storeB.Capture();

        storeA.TryRotate(
            expectedA,
            Token("alice-rotated-token", clock.UtcNow))
            .Should().BeTrue();

        var currentA = storeA.Capture();

        currentA.Token!.Token
            .Should().Be("alice-rotated-token");

        currentA.Generation.Should().Be(
            expectedA.Generation + 1);

        currentA.Epoch.Should().Be(expectedA.Epoch);

        storeB.Capture().Should().Be(expectedB);
    }

    [Fact]
    public async Task Logout_Should_Not_Clear_Another_Scope()
    {
        await using var provider = CreateProvider();

        await using var scopeA =
            provider.CreateAsyncScope();

        await using var scopeB =
            provider.CreateAsyncScope();

        var storeA = scopeA.ServiceProvider
            .GetRequiredService<IUAuthTokenStore>();

        var storeB = scopeB.ServiceProvider
            .GetRequiredService<IUAuthTokenStore>();

        var clock = provider
            .GetRequiredService<IClock>();

        storeA.Replace(Token(
            "alice-token",
            clock.UtcNow));

        storeB.Replace(Token(
            "bob-token",
            clock.UtcNow));

        var expectedA = storeA.Capture();

        var expectedB = storeB.Capture();

        storeA.Clear();

        var currentA = storeA.Capture();

        currentA.Token.Should().BeNull();

        currentA.Epoch.Should().Be(
            expectedA.Epoch + 1);

        storeB.Capture().Should().Be(expectedB);
    }

    [Fact]
    public async Task Authentication_Schedule_Should_Be_Isolated_Per_Scope()
    {
        await using var provider = CreateProvider();

        await using var scopeA =
            provider.CreateAsyncScope();

        await using var scopeB =
            provider.CreateAsyncScope();

        var storeA = scopeA.ServiceProvider
            .GetRequiredService<IUAuthTokenStore>();

        var storeB = scopeB.ServiceProvider
            .GetRequiredService<IUAuthTokenStore>();

        var scheduleA = scopeA.ServiceProvider
            .GetRequiredService<UAuthRefreshSchedule>();

        var scheduleB = scopeB.ServiceProvider
            .GetRequiredService<UAuthRefreshSchedule>();

        var snapshotA = storeA.Capture();

        var snapshotB = storeB.Capture();

        scheduleA.MarkAuthenticated(snapshotA);

        scheduleA.IsAuthenticated(snapshotA)
            .Should().BeTrue();

        scheduleA.GetNextRefreshAt(snapshotA)
            .Should().NotBeNull();

        scheduleB.IsAuthenticated(snapshotB)
            .Should().BeFalse();

        scheduleB.GetNextRefreshAt(snapshotB)
            .Should().BeNull();
    }

    [Fact]
    public async Task Jwt_Schedules_Should_Use_Their_Own_Credentials()
    {
        await using var provider = CreateProvider();

        await using var scopeA =
            provider.CreateAsyncScope();

        await using var scopeB =
            provider.CreateAsyncScope();

        var clock = provider
            .GetRequiredService<IClock>();

        var now = clock.UtcNow;

        var storeA = scopeA.ServiceProvider
            .GetRequiredService<IUAuthTokenStore>();

        var storeB = scopeB.ServiceProvider
            .GetRequiredService<IUAuthTokenStore>();

        var scheduleA = scopeA.ServiceProvider
            .GetRequiredService<UAuthRefreshSchedule>();

        var scheduleB = scopeB.ServiceProvider
            .GetRequiredService<UAuthRefreshSchedule>();

        storeA.Replace(Token(
            "alice-token",
            now,
            TimeSpan.FromMinutes(10)));

        storeB.Replace(Token(
            "bob-token",
            now,
            TimeSpan.FromMinutes(20)));

        var snapshotA = storeA.Capture();

        var snapshotB = storeB.Capture();

        scheduleA.MarkAuthenticated(snapshotA);

        scheduleB.MarkAuthenticated(snapshotB);

        scheduleA.GetNextRefreshAt(snapshotA)
            .Should().Be(now.AddMinutes(9));

        scheduleB.GetNextRefreshAt(snapshotB)
            .Should().Be(now.AddMinutes(19));
    }

    [Fact]
    public async Task Concurrent_Refreshes_From_Different_Scopes_Should_Not_Share_Flight()
    {
        var executorA = new Mock<IUAuthRefreshExecutor>();

        var executorB = new Mock<IUAuthRefreshExecutor>();

        var executorCount = 0;

        await using var provider = CreateProvider(services =>
        {
            services.RemoveAll<IUAuthRefreshExecutor>();

            services.AddScoped<IUAuthRefreshExecutor>(_ =>
                Interlocked.Increment(ref executorCount) == 1
                    ? executorA.Object
                    : executorB.Object);
        });

        await using var scopeA =
            provider.CreateAsyncScope();

        await using var scopeB =
            provider.CreateAsyncScope();

        var storeA = scopeA.ServiceProvider
            .GetRequiredService<IUAuthTokenStore>();

        var storeB = scopeB.ServiceProvider
            .GetRequiredService<IUAuthTokenStore>();

        var coordinatorA = scopeA.ServiceProvider
            .GetRequiredService<IUAuthRefreshCoordinator>();

        var coordinatorB = scopeB.ServiceProvider
            .GetRequiredService<IUAuthRefreshCoordinator>();

        var clock = provider
            .GetRequiredService<IClock>();

        storeA.Replace(Token(
            "alice-token",
            clock.UtcNow));

        storeB.Replace(Token(
            "bob-token",
            clock.UtcNow));

        var expectedA = storeA.Capture();

        var expectedB = storeB.Capture();

        var pendingA =
            new TaskCompletionSource<RefreshResult>(
                TaskCreationOptions.RunContinuationsAsynchronously);

        var pendingB =
            new TaskCompletionSource<RefreshResult>(
                TaskCreationOptions.RunContinuationsAsynchronously);

        executorA
            .Setup(x => x.ExecuteAsync(
                UAuthRefreshTrigger.Manual,
                expectedA))
            .Returns(pendingA.Task);

        executorB
            .Setup(x => x.ExecuteAsync(
                UAuthRefreshTrigger.Manual,
                expectedB))
            .Returns(pendingB.Task);

        var ct = TestContext.Current.CancellationToken;

        var refreshA = coordinatorA.RefreshIfCurrentAsync(
            UAuthRefreshTrigger.Manual,
            expectedA,
            ct);

        var refreshB = coordinatorB.RefreshIfCurrentAsync(
            UAuthRefreshTrigger.Manual,
            expectedB,
            ct);

        try
        {
            executorA.Verify(x => x.ExecuteAsync(
                UAuthRefreshTrigger.Manual,
                expectedA),
                Times.Once);

            executorB.Verify(x => x.ExecuteAsync(
                UAuthRefreshTrigger.Manual,
                expectedB),
                Times.Once);

            refreshA.IsCompleted.Should().BeFalse();

            refreshB.IsCompleted.Should().BeFalse();

            storeA.TryRotate(
                expectedA,
                Token("alice-rotated", clock.UtcNow))
                .Should().BeTrue();

            pendingA.SetResult(new RefreshResult
            {
                IsSuccess = true,
                Status = 204,
                Outcome = RefreshOutcome.Rotated
            });

            var resultA = await refreshA.WaitAsync(
                TimeSpan.FromSeconds(5),
                ct);

            resultA.IsSuccess.Should().BeTrue();

            refreshB.IsCompleted.Should().BeFalse();

            storeB.Capture().Should().Be(expectedB);

            pendingB.SetResult(new RefreshResult
            {
                IsSuccess = false,
                Status = 429,
                Outcome = RefreshOutcome.None,
                ErrorCode = "rate_limited",
                RetryAfter = TimeSpan.FromSeconds(30)
            });

            var resultB = await refreshB.WaitAsync(
                TimeSpan.FromSeconds(5),
                ct);

            resultB.Status.Should().Be(429);

            storeA.Capture().Token!.Token
                .Should().Be("alice-rotated");

            storeB.Capture().Token!.Token
                .Should().Be("bob-token");
        }
        finally
        {
            pendingA.TrySetResult(new RefreshResult
            {
                IsSuccess = true,
                Status = 204
            });

            pendingB.TrySetResult(new RefreshResult
            {
                IsSuccess = true,
                Status = 204
            });
        }
    }

    [Fact]
    public async Task Refresh_Rate_Limit_Should_Not_Leak_Between_Scopes()
    {
        var transportA = new Mock<IUAuthRefreshTransport>();

        var transportB = new Mock<IUAuthRefreshTransport>();

        var transportCount = 0;

        transportA
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = false,
                Status = 429,
                RetryAfter = "120"
            });

        transportB
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "touched"
            });

        await using var provider = CreateProvider(services =>
        {
            services.RemoveAll<IUAuthRefreshTransport>();

            services.AddScoped<IUAuthRefreshTransport>(_ =>
                Interlocked.Increment(ref transportCount) == 1
                    ? transportA.Object
                    : transportB.Object);
        });

        await using var scopeA =
            provider.CreateAsyncScope();

        await using var scopeB =
            provider.CreateAsyncScope();

        var executorA = scopeA.ServiceProvider
            .GetRequiredService<IUAuthRefreshExecutor>();

        var executorB = scopeB.ServiceProvider
            .GetRequiredService<IUAuthRefreshExecutor>();

        var storeA = scopeA.ServiceProvider
            .GetRequiredService<IUAuthTokenStore>();

        var storeB = scopeB.ServiceProvider
            .GetRequiredService<IUAuthTokenStore>();

        var clock = provider
            .GetRequiredService<IClock>();

        storeA.Replace(Token(
            "alice-token",
            clock.UtcNow));

        storeB.Replace(Token(
            "bob-token",
            clock.UtcNow));

        var expectedA = storeA.Capture();

        var expectedB = storeB.Capture();

        var resultA = await executorA.ExecuteAsync(
            UAuthRefreshTrigger.Manual,
            expectedA);

        resultA.Status.Should().Be(429);

        var resultB = await executorB.ExecuteAsync(
            UAuthRefreshTrigger.Manual,
            expectedB);

        resultB.IsSuccess.Should().BeTrue();

        resultB.Status.Should().Be(204);

        var throttledA = await executorA.ExecuteAsync(
            UAuthRefreshTrigger.Reactive,
            expectedA);

        throttledA.Status.Should().Be(429);

        transportA.Verify(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Once);

        transportB.Verify(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Once);

        storeA.Capture().Should().Be(expectedA);

        storeB.Capture().Should().Be(expectedB);
    }

    [Fact]
    public async Task Disposing_One_Scope_Should_Not_Dispose_Another_Coordinator()
    {
        await using var provider = CreateProvider();

        var scopeA = provider.CreateAsyncScope();

        await using var scopeB =
            provider.CreateAsyncScope();

        var coordinatorA = scopeA.ServiceProvider
            .GetRequiredService<ISessionCoordinator>();

        var coordinatorB = scopeB.ServiceProvider
            .GetRequiredService<ISessionCoordinator>();

        await scopeA.DisposeAsync();

        var ct = TestContext.Current.CancellationToken;

        Func<Task> startA = () =>
            coordinatorA.StartAsync(ct);

        await startA.Should()
            .ThrowAsync<ObjectDisposedException>();

        Func<Task> startB = () =>
            coordinatorB.StartAsync(ct);

        await startB.Should()
            .NotThrowAsync();

        await coordinatorB.StopAsync();
    }
}
