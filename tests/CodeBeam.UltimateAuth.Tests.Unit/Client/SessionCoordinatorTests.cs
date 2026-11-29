using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Blazor.Infrastructure;
using CodeBeam.UltimateAuth.Client.Diagnostics;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class SessionCoordinatorTests
{
    [Fact]
    public async Task StartAsync_should_not_start_when_auto_refresh_disabled()
    {
        var clock = new TestClock();
        var store = new InMemoryUAuthTokenStore();
        var refresh = new Mock<IUAuthRefreshCoordinator>();
        var diagnostics = new UAuthClientDiagnostics();

        var options = Options.Create(new UAuthClientOptions
        {
            AutoRefresh = new UAuthClientAutoRefreshOptions
            {
                Background = false
            }
        });

        await using var coordinator = CreateCoordinator(
            clock, store, refresh.Object, diagnostics, options);

        await coordinator.StartAsync(
            ct: TestContext.Current.CancellationToken);

        Assert.False(diagnostics.IsRunning);

        refresh.Verify(x => x.RefreshIfCurrentAsync(
            It.IsAny<UAuthRefreshTrigger>(),
            It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Fact]
    public async Task ReauthRequired_should_raise_event()
    {
        var clock = new TestClock();
        var store = new InMemoryUAuthTokenStore();
        var refresh = new Mock<IUAuthRefreshCoordinator>();
        var diagnostics = new UAuthClientDiagnostics();

        refresh.Setup(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
            {
                store.Clear();

                return new RefreshResult
                {
                    Status = 401,
                    Outcome = RefreshOutcome.ReauthRequired
                };
            });

        var options = Options.Create(new UAuthClientOptions
        {
            AutoRefresh = new UAuthClientAutoRefreshOptions
            {
                Background = true,
                Interval = TimeSpan.FromSeconds(5)
            },
            Reauth = new UAuthClientReauthOptions
            {
                Behavior = ReauthBehavior.RaiseEvent
            }
        });

        await using var coordinator = CreateCoordinator(
            clock, store, refresh.Object, diagnostics, options);

        var triggered = false;
        coordinator.ReauthRequired += () => triggered = true;

        await coordinator.TickAsync(
            ct: TestContext.Current.CancellationToken);

        Assert.True(triggered);
        Assert.True(diagnostics.IsTerminated);

        refresh.Verify(x => x.RefreshIfCurrentAsync(
            UAuthRefreshTrigger.Background,
            It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Once);
    }

    private static SessionCoordinator CreateCoordinator(
        TestClock clock,
        IUAuthTokenStore store,
        IUAuthRefreshCoordinator refresh,
        UAuthClientDiagnostics diagnostics,
        IOptions<UAuthClientOptions> options)
    {
        var schedule = new UAuthRefreshSchedule(store, options, clock);

        return new SessionCoordinator(
            Mock.Of<IUAuthClient>(),
            Mock.Of<NavigationManager>(),
            options,
            diagnostics,
            schedule,
            refresh,
            clock,
            store,
            NullLogger<SessionCoordinator>.Instance);
    }
}
