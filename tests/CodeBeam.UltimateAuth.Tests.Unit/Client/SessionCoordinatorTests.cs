using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;
﻿using AwesomeAssertions;
using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Blazor.Infrastructure;
using CodeBeam.UltimateAuth.Client.Diagnostics;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Contracts;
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
    public async Task Background_Refresh_Should_Preserve_Authentication_Epoch()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        f.SetupResult(expected, () =>
        {
            f.Store.TryRotate(
                expected,
                f.Token("rotated-token"))
                .Should().BeTrue();

            f.Schedule.MarkRefreshed(expected);

            return CoordinatorFixture.Success();
        });

        var reauthEvents = 0;

        f.Sut.ReauthRequired += () => reauthEvents++;

        await f.Sut.TickAsync(
            TestContext.Current.CancellationToken);

        var current = f.Store.Capture();

        current.Epoch.Should().Be(expected.Epoch);

        current.Generation.Should().Be(
            expected.Generation + 1);

        current.Token!.Token.Should().Be("rotated-token");

        f.Schedule.IsDue(current).Should().BeFalse();

        f.Diagnostics.IsTerminated.Should().BeFalse();

        reauthEvents.Should().Be(0);

        f.VerifyRefresh(Times.Once());
    }

    [Fact]
    public async Task Background_Refresh_Should_Support_Cookie_Only_Authentication()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateCookie();

        f.Clock.Advance(TimeSpan.FromMinutes(5));

        f.Schedule.IsDue(expected).Should().BeTrue();

        f.SetupResult(expected, () =>
        {
            f.Schedule.MarkRefreshed(expected);

            return new RefreshResult
            {
                IsSuccess = true,
                Status = 204,
                Outcome = RefreshOutcome.Touched
            };
        });

        await f.Sut.TickAsync(
            TestContext.Current.CancellationToken);

        f.Store.Capture().Should().Be(expected);

        f.Schedule.IsAuthenticated(expected)
            .Should().BeTrue();

        f.Schedule.IsDue(expected).Should().BeFalse();

        f.Schedule.GetNextRefreshAt(expected)
            .Should().Be(f.Clock.UtcNow.AddMinutes(5));

        f.Diagnostics.IsTerminated.Should().BeFalse();

        f.VerifyRefresh(Times.Once());
    }

    [Theory]
    [InlineData(400)]
    [InlineData(403)]
    [InlineData(409)]
    [InlineData(503)]
    public async Task Background_Failure_Should_Not_Terminate_Coordinator(int status)
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        f.SetupResult(expected, () => new RefreshResult
        {
            IsSuccess = false,
            Status = status,
            Outcome = RefreshOutcome.None
        });

        var reauthEvents = 0;

        f.Sut.ReauthRequired += () => reauthEvents++;

        await f.Sut.TickAsync(
            TestContext.Current.CancellationToken);

        f.Store.Capture().Should().Be(expected);

        f.Diagnostics.IsTerminated.Should().BeFalse();

        reauthEvents.Should().Be(0);

        f.VerifyRefresh(Times.Once());
    }

    [Fact]
    public async Task Authoritative_Reauth_Should_Terminate_Coordinator_And_Raise_Event()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        f.SetupResult(expected, () =>
        {
            f.Store.TryClear(expected)
                .Should().BeTrue();

            f.Schedule.MarkUnauthenticated(
                expected.Epoch);

            return CoordinatorFixture.Reauth();
        });

        var reauthEvents = 0;

        f.Sut.ReauthRequired += () => reauthEvents++;

        await f.Sut.TickAsync(
            TestContext.Current.CancellationToken);

        var current = f.Store.Capture();

        current.Token.Should().BeNull();

        current.Epoch.Should().Be(expected.Epoch + 1);

        f.Diagnostics.IsTerminated.Should().BeTrue();

        reauthEvents.Should().Be(1);

        f.VerifyRefresh(Times.Once());
    }

    [Fact]
    public async Task NonAuthoritative_Reauth_Should_Not_Terminate_Coordinator()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        f.SetupResult(
            expected,
            CoordinatorFixture.Reauth);

        var reauthEvents = 0;

        f.Sut.ReauthRequired += () => reauthEvents++;

        await f.Sut.TickAsync(
            TestContext.Current.CancellationToken);

        f.Store.Capture().Should().Be(expected);

        f.Diagnostics.IsTerminated.Should().BeFalse();

        reauthEvents.Should().Be(0);

        f.VerifyRefresh(Times.Once());
    }

    [Fact]
    public async Task Stale_Reauth_Result_Should_Not_Terminate_New_Authentication()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        var pending = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        f.Refresh
            .Setup(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                expected,
                It.IsAny<CancellationToken>()))
            .Returns(pending.Task);

        var reauthEvents = 0;

        f.Sut.ReauthRequired += () => reauthEvents++;

        var tick = f.Sut.TickAsync(
            TestContext.Current.CancellationToken);

        tick.IsCompleted.Should().BeFalse();

        f.Store.TryClear(expected).Should().BeTrue();

        f.Schedule.MarkUnauthenticated(expected.Epoch);

        f.Store.Replace(f.Token("another-user-token"));

        var current = f.Store.Capture();

        f.Schedule.MarkAuthenticated(current);

        pending.SetResult(CoordinatorFixture.Reauth());

        await tick;

        f.Store.Capture().Should().Be(current);

        f.Schedule.IsAuthenticated(current)
            .Should().BeTrue();

        f.Diagnostics.IsTerminated.Should().BeFalse();

        reauthEvents.Should().Be(0);

        f.VerifyRefresh(Times.Once());
    }

    [Fact]
    public async Task Background_Refresh_Should_Respect_RetryAfter_Boundary()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        f.Refresh
            .SetupSequence(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                expected,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(CoordinatorFixture.Throttle(30))
            .ReturnsAsync(CoordinatorFixture.Success());

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.TickAsync(ct);

        f.VerifyRefresh(Times.Once());

        f.Clock.Advance(
            TimeSpan.FromSeconds(30) -
            TimeSpan.FromTicks(1));

        await f.Sut.TickAsync(ct);

        f.VerifyRefresh(Times.Once());

        f.Clock.Advance(TimeSpan.FromTicks(1));

        await f.Sut.TickAsync(ct);

        f.VerifyRefresh(Times.Exactly(2));

        f.Diagnostics.IsTerminated.Should().BeFalse();
    }

    [Fact]
    public async Task Stale_Rate_Limit_Result_Should_Not_Throttle_New_Authentication()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        var pending = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        f.Refresh
            .Setup(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                expected,
                It.IsAny<CancellationToken>()))
            .Returns(pending.Task);

        var ct = TestContext.Current.CancellationToken;

        var tick = f.Sut.TickAsync(ct);

        f.Store.Replace(f.Token(
            "another-user-token",
            TimeSpan.FromSeconds(30)));

        var current = f.Store.Capture();

        f.Schedule.MarkAuthenticated(current);

        f.SetupResult(
            current,
            CoordinatorFixture.Success);

        pending.SetResult(
            CoordinatorFixture.Throttle(120));

        await tick;

        f.Clock.Advance(TimeSpan.FromSeconds(15));

        f.Schedule.IsDue(current).Should().BeTrue();

        await f.Sut.TickAsync(ct);

        f.VerifyRefresh(Times.Exactly(2));

        f.Store.Capture().Should().Be(current);

        f.Diagnostics.IsTerminated.Should().BeFalse();
    }

    [Fact]
    public async Task Start_When_Background_Disabled_Should_Not_Execute_Refresh()
    {
        await using var f = new CoordinatorFixture();

        f.Options.AutoRefresh.Background = false;

        f.AuthenticateDue();

        await f.Sut.StartAsync(TestContext.Current.CancellationToken);

        f.VerifyRefresh(Times.Never());
    }

    [Fact]
    public async Task Repeated_Start_Should_Not_Create_Multiple_Background_Loops()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        var entered = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var pending = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        f.Refresh
            .Setup(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                expected,
                It.IsAny<CancellationToken>()))
            .Returns((
                UAuthRefreshTrigger _,
                UAuthTokenSnapshot __,
                CancellationToken ct) =>
            {
                entered.TrySetResult(true);

                return pending.Task.WaitAsync(ct);
            });

        var cancellationToken =
            TestContext.Current.CancellationToken;

        await f.Sut.StartAsync(cancellationToken);

        await entered.Task.WaitAsync(
            TimeSpan.FromSeconds(5),
            cancellationToken);

        for (var i = 0; i < 10; i++)
        {
            await f.Sut.StartAsync(cancellationToken);
        }

        f.VerifyRefresh(Times.Once());

        await f.Sut.StopAsync();

        pending.TrySetResult(
            CoordinatorFixture.Success());
    }

    [Fact]
    public async Task Stop_Should_Cancel_Background_Refresh_Waiter()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        var entered = new TaskCompletionSource<CancellationToken>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var pending = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        f.Refresh
            .Setup(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                expected,
                It.IsAny<CancellationToken>()))
            .Returns((
                UAuthRefreshTrigger _,
                UAuthTokenSnapshot __,
                CancellationToken ct) =>
            {
                entered.TrySetResult(ct);

                return pending.Task.WaitAsync(ct);
            });

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.StartAsync(ct);

        var backgroundToken = await entered.Task.WaitAsync(
            TimeSpan.FromSeconds(5),
            ct);

        backgroundToken.IsCancellationRequested
            .Should().BeFalse();

        await f.Sut.StopAsync();

        backgroundToken.IsCancellationRequested
            .Should().BeTrue();

        // Repeated stop must be safe.
        await f.Sut.StopAsync();

        f.VerifyRefresh(Times.Once());

        pending.TrySetResult(
            CoordinatorFixture.Success());
    }

    [Fact]
    public async Task Coordinator_Should_Be_Restartable_After_Stop()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        var firstEntered = new TaskCompletionSource<CancellationToken>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var secondEntered = new TaskCompletionSource<CancellationToken>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var pending = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var calls = 0;

        f.Refresh
            .Setup(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                expected,
                It.IsAny<CancellationToken>()))
            .Returns((
                UAuthRefreshTrigger _,
                UAuthTokenSnapshot __,
                CancellationToken ct) =>
            {
                if (Interlocked.Increment(ref calls) == 1)
                {
                    firstEntered.TrySetResult(ct);
                }
                else
                {
                    secondEntered.TrySetResult(ct);
                }

                return pending.Task.WaitAsync(ct);
            });

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.StartAsync(ct);

        var firstToken = await firstEntered.Task.WaitAsync(
            TimeSpan.FromSeconds(5),
            ct);

        await f.Sut.StopAsync();

        firstToken.IsCancellationRequested
            .Should().BeTrue();

        await f.Sut.StartAsync(ct);

        var secondToken = await secondEntered.Task.WaitAsync(
            TimeSpan.FromSeconds(5),
            ct);

        secondToken.IsCancellationRequested
            .Should().BeFalse();

        secondToken.Should().NotBe(firstToken);

        f.VerifyRefresh(Times.Exactly(2));

        await f.Sut.StopAsync();

        secondToken.IsCancellationRequested
            .Should().BeTrue();

        pending.TrySetResult(
            CoordinatorFixture.Success());
    }

    [Fact]
    public async Task Start_Should_Honor_PreCancelled_Token()
    {
        await using var f = new CoordinatorFixture();

        f.AuthenticateDue();

        using var cts = new CancellationTokenSource();

        cts.Cancel();

        Func<Task> act = () =>
            f.Sut.StartAsync(cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        f.VerifyRefresh(Times.Never());
    }

    [Fact]
    public async Task Tick_Should_Honor_PreCancelled_Token()
    {
        await using var f = new CoordinatorFixture();

        f.AuthenticateDue();

        using var cts = new CancellationTokenSource();

        cts.Cancel();

        Func<Task> act = () =>
            f.Sut.TickAsync(cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        f.VerifyRefresh(Times.Never());
    }

    [Fact]
    public async Task Dispose_Should_Cancel_Active_Background_Waiter()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        var entered = new TaskCompletionSource<CancellationToken>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var pending = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        f.Refresh
            .Setup(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                expected,
                It.IsAny<CancellationToken>()))
            .Returns((
                UAuthRefreshTrigger _,
                UAuthTokenSnapshot __,
                CancellationToken ct) =>
            {
                entered.TrySetResult(ct);

                return pending.Task.WaitAsync(ct);
            });

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.StartAsync(ct);

        var backgroundToken = await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

        await f.Sut.DisposeAsync();

        backgroundToken.IsCancellationRequested.Should().BeTrue();

        pending.TrySetResult(CoordinatorFixture.Success());
    }

    [Fact]
    public async Task Background_Throttle_Should_Not_Carry_Over_To_New_Authentication()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        f.SetupResult(
            expected,
            () => CoordinatorFixture.Throttle(120));

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.TickAsync(ct);

        f.VerifyRefresh(Times.Once());

        // A different authentication lifecycle starts
        // while the previous one is throttled.
        f.Store.Replace(f.Token(
            "another-user-token",
            TimeSpan.FromSeconds(30)));

        var current = f.Store.Capture();

        f.Schedule.MarkAuthenticated(current);

        f.Clock.Advance(TimeSpan.FromSeconds(15));

        f.Schedule.IsDue(current).Should().BeTrue();

        f.SetupResult(
            current,
            CoordinatorFixture.Success);

        await f.Sut.TickAsync(ct);

        f.Refresh.Verify(x => x.RefreshIfCurrentAsync(
            UAuthRefreshTrigger.Background,
            current,
            It.IsAny<CancellationToken>()),
            Times.Once);

        f.VerifyRefresh(Times.Exactly(2));
    }

    [Fact]
    public async Task Tick_Should_Not_Request_Refresh_Before_Schedule_Is_Due()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateJwt();

        f.Schedule.IsDue(expected).Should().BeFalse();

        f.SetupResult(
            expected,
            CoordinatorFixture.Success);

        await f.Sut.TickAsync(
            TestContext.Current.CancellationToken);

        f.VerifyRefresh(Times.Never());
    }

    [Fact]
    public async Task Anonymous_Tick_Should_Not_Request_Refresh()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.Store.Capture();

        f.Schedule.IsAuthenticated(expected)
            .Should().BeFalse();

        f.Schedule.IsDue(expected).Should().BeFalse();

        f.SetupResult(
            expected,
            CoordinatorFixture.Success);

        await f.Sut.TickAsync(
            TestContext.Current.CancellationToken);

        f.VerifyRefresh(Times.Never());
    }

    [Fact]
    public async Task Tick_Should_Not_Refresh_When_Background_Disabled()
    {
        await using var f = new CoordinatorFixture();

        f.Options.AutoRefresh.Background = false;

        var expected = f.AuthenticateDue();

        f.SetupResult(
            expected,
            CoordinatorFixture.Success);

        await f.Sut.TickAsync(
            TestContext.Current.CancellationToken);

        f.VerifyRefresh(Times.Never());
    }

    [Fact]
    public async Task Background_Throttle_Should_Survive_Token_Rotation_In_Same_Epoch()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        f.SetupResult(
            expected,
            () => CoordinatorFixture.Throttle(120));

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.TickAsync(ct);

        f.VerifyRefresh(Times.Once());

        f.Store.TryRotate(
            expected,
            f.Token(
                "rotated-token",
                TimeSpan.FromSeconds(30)))
            .Should().BeTrue();

        f.Schedule.MarkRefreshed(expected);

        var current = f.Store.Capture();

        current.Epoch.Should().Be(expected.Epoch);

        f.Clock.Advance(TimeSpan.FromSeconds(15));

        f.Schedule.IsDue(current).Should().BeTrue();

        f.SetupResult(
            current,
            CoordinatorFixture.Success);

        await f.Sut.TickAsync(ct);

        f.VerifyRefresh(Times.Once());

        f.Clock.Advance(TimeSpan.FromSeconds(105));

        await f.Sut.TickAsync(ct);

        f.VerifyRefresh(Times.Exactly(2));
    }

    [Fact]
    public async Task New_Cookie_Authentication_Should_Not_Inherit_Previous_Throttle()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        f.SetupResult(
            expected,
            () => CoordinatorFixture.Throttle(600));

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.TickAsync(ct);

        f.VerifyRefresh(Times.Once());

        f.Store.Clear();

        f.Schedule.MarkUnauthenticated(expected.Epoch);

        var current = f.AuthenticateCookie();

        f.Clock.Advance(TimeSpan.FromMinutes(5));

        f.Schedule.IsDue(current).Should().BeTrue();

        f.SetupResult(
            current,
            CoordinatorFixture.Success);

        await f.Sut.TickAsync(ct);

        f.VerifyRefresh(Times.Exactly(2));

        f.Schedule.IsAuthenticated(current)
            .Should().BeTrue();
    }

    [Fact]
    public async Task Concurrent_Starts_Should_Create_Only_One_Background_Loop()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        var entered = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var pending = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var startGate = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        f.Refresh
            .Setup(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                expected,
                It.IsAny<CancellationToken>()))
            .Returns((
                UAuthRefreshTrigger _,
                UAuthTokenSnapshot __,
                CancellationToken ct) =>
            {
                entered.TrySetResult(true);

                return pending.Task.WaitAsync(ct);
            });

        var ct = TestContext.Current.CancellationToken;

        var starts = Enumerable.Range(0, 32)
            .Select(_ => Task.Run(async () =>
            {
                await startGate.Task.WaitAsync(ct);

                await f.Sut.StartAsync(ct);
            }, ct))
            .ToArray();

        try
        {
            startGate.SetResult(true);

            await Task.WhenAll(starts)
                .WaitAsync(TimeSpan.FromSeconds(5), ct);

            await entered.Task.WaitAsync(
                TimeSpan.FromSeconds(5), ct);

            f.VerifyRefresh(Times.Once());
        }
        finally
        {
            pending.TrySetResult(
                CoordinatorFixture.Success());

            await f.Sut.StopAsync();
        }
    }

    [Fact]
    public async Task Stop_Should_Wait_For_Background_Loop_To_Exit()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        var entered = new TaskCompletionSource<CancellationToken>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var pending = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        f.Refresh
            .Setup(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                expected,
                It.IsAny<CancellationToken>()))
            .Returns((
                UAuthRefreshTrigger _,
                UAuthTokenSnapshot __,
                CancellationToken ct) =>
            {
                entered.TrySetResult(ct);

                // Simulate a waiter that has not yet
                // completed its cancellation cleanup.
                return pending.Task;
            });

        var ct = TestContext.Current.CancellationToken;

        var deadline = TimeSpan.FromSeconds(5);
        Task? stop = null;
        Exception? failure = null;
        try
        {
            await f.Sut.StartAsync(ct);
            var backgroundToken = await entered.Task.WaitAsync(deadline, ct);
            stop = f.Sut.StopAsync();

            backgroundToken.IsCancellationRequested
                .Should().BeTrue();

            stop.IsCompleted.Should().BeFalse();
        }
        catch (Exception ex)
        {
            failure = ex;
            throw;
        }
        finally
        {
            pending.TrySetResult(
                CoordinatorFixture.Success());

            await TestOperation.DrainAsync(stop ?? f.Sut.StopAsync(), "client refresh loop stop", deadline, failure);
        }

        f.VerifyRefresh(Times.Once());
    }

    [Fact]
    public async Task Concurrent_Stops_Should_Wait_For_Same_Background_Loop()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        var entered = new TaskCompletionSource<CancellationToken>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var pending = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        f.Refresh
            .Setup(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                expected,
                It.IsAny<CancellationToken>()))
            .Returns((
                UAuthRefreshTrigger _,
                UAuthTokenSnapshot __,
                CancellationToken ct) =>
            {
                entered.TrySetResult(ct);

                return pending.Task;
            });

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.StartAsync(ct);

        var backgroundToken = await entered.Task.WaitAsync(
            TimeSpan.FromSeconds(5), ct);

        var stops = Enumerable.Range(0, 16)
            .Select(_ => f.Sut.StopAsync())
            .ToArray();

        try
        {
            backgroundToken.IsCancellationRequested
                .Should().BeTrue();

            stops.Should().OnlyContain(
                task => !task.IsCompleted);
        }
        finally
        {
            pending.TrySetResult(
                CoordinatorFixture.Success());

            await Task.WhenAll(stops)
                .WaitAsync(TimeSpan.FromSeconds(5), ct);
        }

        f.VerifyRefresh(Times.Once());
    }

    [Fact]
    public async Task Start_During_Stop_Should_Wait_For_Previous_Loop()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        var firstEntered = new TaskCompletionSource<CancellationToken>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var secondEntered = new TaskCompletionSource<CancellationToken>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var firstPending = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var secondPending = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var calls = 0;

        f.Refresh
            .Setup(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                expected,
                It.IsAny<CancellationToken>()))
            .Returns((
                UAuthRefreshTrigger _,
                UAuthTokenSnapshot __,
                CancellationToken ct) =>
            {
                if (Interlocked.Increment(ref calls) == 1)
                {
                    firstEntered.TrySetResult(ct);

                    return firstPending.Task;
                }

                secondEntered.TrySetResult(ct);

                return secondPending.Task.WaitAsync(ct);
            });

        var cancellationToken =
            TestContext.Current.CancellationToken;

        await f.Sut.StartAsync(cancellationToken);

        var firstToken = await firstEntered.Task.WaitAsync(
            TimeSpan.FromSeconds(5),
            cancellationToken);

        var stop = f.Sut.StopAsync();

        var restart = f.Sut.StartAsync(cancellationToken);

        try
        {
            firstToken.IsCancellationRequested
                .Should().BeTrue();

            restart.IsCompleted.Should().BeFalse();

            secondEntered.Task.IsCompleted
                .Should().BeFalse();

            f.VerifyRefresh(Times.Once());

            firstPending.SetResult(
                CoordinatorFixture.Success());

            await stop.WaitAsync(
                TimeSpan.FromSeconds(5),
                cancellationToken);

            await restart.WaitAsync(
                TimeSpan.FromSeconds(5),
                cancellationToken);

            var secondToken =
                await secondEntered.Task.WaitAsync(
                    TimeSpan.FromSeconds(5),
                    cancellationToken);

            secondToken.IsCancellationRequested
                .Should().BeFalse();

            secondToken.Should().NotBe(firstToken);

            f.VerifyRefresh(Times.Exactly(2));
        }
        finally
        {
            firstPending.TrySetResult(
                CoordinatorFixture.Success());

            secondPending.TrySetResult(
                CoordinatorFixture.Success());

            await f.Sut.StopAsync();
        }
    }

    [Fact]
    public async Task Start_After_Dispose_Should_Throw()
    {
        await using var f = new CoordinatorFixture();

        f.AuthenticateDue();

        await f.Sut.DisposeAsync();

        Func<Task> act = () => f.Sut.StartAsync(
            TestContext.Current.CancellationToken);

        await act.Should()
            .ThrowAsync<ObjectDisposedException>();

        f.VerifyRefresh(Times.Never());
    }

    [Fact]
    public async Task Tick_After_Dispose_Should_Throw()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        f.SetupResult(
            expected,
            CoordinatorFixture.Success);

        await f.Sut.DisposeAsync();

        Func<Task> act = () => f.Sut.TickAsync(
            TestContext.Current.CancellationToken);

        await act.Should()
            .ThrowAsync<ObjectDisposedException>();

        f.VerifyRefresh(Times.Never());
    }

    [Fact]
    public async Task Repeated_Dispose_Should_Be_Safe()
    {
        await using var f = new CoordinatorFixture();

        await f.Sut.DisposeAsync();

        await f.Sut.DisposeAsync();

        await f.Sut.DisposeAsync();

        await f.Sut.StopAsync();

        f.VerifyRefresh(Times.Never());
    }

    [Fact]
    public async Task Dispose_Should_Wait_For_Background_Loop_To_Exit()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        var entered = new TaskCompletionSource<CancellationToken>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var pending = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        f.Refresh
            .Setup(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                expected,
                It.IsAny<CancellationToken>()))
            .Returns((
                UAuthRefreshTrigger _,
                UAuthTokenSnapshot __,
                CancellationToken ct) =>
            {
                entered.TrySetResult(ct);

                return pending.Task;
            });

        var ct = TestContext.Current.CancellationToken;

        var deadline = TimeSpan.FromSeconds(5);
        Task? dispose = null;
        Exception? failure = null;
        try
        {
            await f.Sut.StartAsync(ct);
            var backgroundToken = await entered.Task.WaitAsync(deadline, ct);
            dispose = f.Sut.DisposeAsync().AsTask();

            backgroundToken.IsCancellationRequested
                .Should().BeTrue();

            dispose.IsCompleted.Should().BeFalse();
        }
        catch (Exception ex)
        {
            failure = ex;
            throw;
        }
        finally
        {
            pending.TrySetResult(
                CoordinatorFixture.Success());

            await TestOperation.DrainAsync(dispose ?? f.Sut.DisposeAsync().AsTask(), "client refresh loop dispose", deadline, failure);
        }

        f.VerifyRefresh(Times.Once());
    }

    [Fact]
    public async Task Cancelled_Background_Waiter_Should_Not_Raise_Reauth_Event()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        var pending = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        f.Refresh
            .Setup(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                expected,
                It.IsAny<CancellationToken>()))
            .Returns(pending.Task);

        var reauthEvents = 0;

        f.Sut.ReauthRequired += () => reauthEvents++;

        using var cts = new CancellationTokenSource();

        var tick = f.Sut.TickAsync(cts.Token);

        tick.IsCompleted.Should().BeFalse();

        cts.Cancel();

        f.Store.TryClear(expected)
            .Should().BeTrue();

        f.Schedule.MarkUnauthenticated(expected.Epoch);

        pending.SetResult(
            CoordinatorFixture.Reauth());

        await tick;

        reauthEvents.Should().Be(0);

        f.Diagnostics.IsTerminated.Should().BeFalse();

        f.Store.Capture().Token.Should().BeNull();

        f.VerifyRefresh(Times.Once());
    }

    [Fact]
    public async Task Cancelled_Background_Waiter_Should_Not_Apply_Throttle()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        var pending = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        f.Refresh
            .SetupSequence(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                expected,
                It.IsAny<CancellationToken>()))
            .Returns(pending.Task)
            .ReturnsAsync(CoordinatorFixture.Success());

        using var cts = new CancellationTokenSource();

        var tick = f.Sut.TickAsync(cts.Token);

        tick.IsCompleted.Should().BeFalse();

        cts.Cancel();

        pending.SetResult(
            CoordinatorFixture.Throttle(120));

        await tick;

        await f.Sut.TickAsync(
            TestContext.Current.CancellationToken);

        f.VerifyRefresh(Times.Exactly(2));

        f.Store.Capture().Should().Be(expected);

        f.Diagnostics.IsTerminated.Should().BeFalse();
    }

    [Fact]
    public async Task Dispose_During_Pending_Restart_Should_Prevent_New_Loop()
    {
        await using var f = new CoordinatorFixture();

        var expected = f.AuthenticateDue();

        var entered = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var pending = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        f.Refresh
            .Setup(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                expected,
                It.IsAny<CancellationToken>()))
            .Returns(() =>
            {
                entered.TrySetResult(true);

                return pending.Task;
            });

        var ct = TestContext.Current.CancellationToken;

        await f.Sut.StartAsync(ct);

        await entered.Task.WaitAsync(
            TimeSpan.FromSeconds(5),
            ct);

        var stop = f.Sut.StopAsync();

        var restart = f.Sut.StartAsync(ct);

        var dispose = f.Sut.DisposeAsync().AsTask();

        try
        {
            stop.IsCompleted.Should().BeFalse();

            restart.IsCompleted.Should().BeFalse();

            dispose.IsCompleted.Should().BeFalse();
        }
        finally
        {
            pending.TrySetResult(
                CoordinatorFixture.Success());

            await Task.WhenAll(stop, dispose)
                .WaitAsync(TimeSpan.FromSeconds(5), ct);
        }

        Func<Task> act = () => restart.WaitAsync(
            TimeSpan.FromSeconds(5),
            ct);

        await act.Should()
            .ThrowAsync<ObjectDisposedException>();

        f.VerifyRefresh(Times.Once());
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

    private sealed class CoordinatorFixture : IAsyncDisposable
    {
        public TestClock Clock { get; } = new(
            new DateTimeOffset(
                2026, 1, 1, 12, 0, 0, TimeSpan.Zero));

        public InMemoryUAuthTokenStore Store { get; } = new();

        public Mock<IUAuthRefreshCoordinator> Refresh { get; } = new();

        public UAuthClientDiagnostics Diagnostics { get; } = new();

        public UAuthClientOptions Options { get; } = new()
        {
            AutoRefresh = new UAuthClientAutoRefreshOptions
            {
                Background = true,
                Reactive = true,
                Proactive = true,
                Interval = TimeSpan.FromMinutes(5),
                RefreshBeforeExpiration = TimeSpan.FromMinutes(1)
            }
        };

        public UAuthRefreshSchedule Schedule { get; }

        public SessionCoordinator Sut { get; }

        public CoordinatorFixture()
        {
            Options.Reauth.Behavior = ReauthBehavior.RaiseEvent;

            var options = Microsoft.Extensions.Options.Options
                .Create(Options);

            Schedule = new UAuthRefreshSchedule(
                Store,
                options,
                Clock);

            Sut = new SessionCoordinator(
                Mock.Of<IUAuthClient>(),
                Mock.Of<NavigationManager>(),
                options,
                Diagnostics,
                Schedule,
                Refresh.Object,
                Clock,
                Store,
                NullLogger<SessionCoordinator>.Instance);
        }

        public AccessToken Token(string value, TimeSpan? lifetime = null)
        {
            return new AccessToken
            {
                Token = value,
                Format = TokenFormat.Jwt,
                ExpiresAt = Clock.UtcNow + (lifetime ?? TimeSpan.FromMinutes(10))
            };
        }

        public UAuthTokenSnapshot AuthenticateJwt(TimeSpan? lifetime = null)
        {
            Store.Replace(Token("original-token", lifetime));

            var snapshot = Store.Capture();

            Schedule.MarkAuthenticated(snapshot);

            return snapshot;
        }

        public UAuthTokenSnapshot AuthenticateCookie()
        {
            Store.Clear();

            var snapshot = Store.Capture();

            Schedule.MarkAuthenticated(snapshot);

            return snapshot;
        }

        public UAuthTokenSnapshot AuthenticateDue()
        {
            var snapshot = AuthenticateJwt();

            Clock.Advance(TimeSpan.FromMinutes(9));

            Schedule.IsDue(snapshot).Should().BeTrue();

            return snapshot;
        }

        public void SetupResult(UAuthTokenSnapshot expected, Func<RefreshResult> result)
        {
            Refresh
                .Setup(x => x.RefreshIfCurrentAsync(
                    UAuthRefreshTrigger.Background,
                    expected,
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(result);
        }

        public void VerifyRefresh(Times times)
        {
            Refresh.Verify(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Background,
                It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()),
                times);
        }

        public static RefreshResult Success()
        {
            return new RefreshResult
            {
                IsSuccess = true,
                Status = 204,
                Outcome = RefreshOutcome.Rotated
            };
        }

        public static RefreshResult Reauth()
        {
            return new RefreshResult
            {
                IsSuccess = false,
                Status = 401,
                Outcome = RefreshOutcome.ReauthRequired
            };
        }

        public static RefreshResult Throttle(int seconds = 30)
        {
            return new RefreshResult
            {
                IsSuccess = false,
                Status = 429,
                Outcome = RefreshOutcome.None,
                ErrorCode = "rate_limited",
                RetryAfter = TimeSpan.FromSeconds(seconds)
            };
        }

        public ValueTask DisposeAsync()
        {
            return Sut.DisposeAsync();
        }
    }
}
