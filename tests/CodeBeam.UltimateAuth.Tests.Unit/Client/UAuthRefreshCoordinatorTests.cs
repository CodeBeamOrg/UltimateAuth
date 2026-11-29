using AwesomeAssertions;
using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.Extensions.Options;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit.Client;

public class UAuthRefreshCoordinatorTests
{
    private readonly Mock<IUAuthRefreshExecutor> _executor = new();
    private readonly InMemoryUAuthTokenStore _tokenStore = new();
    private readonly TestClock _clock = new();

    private UAuthRefreshCoordinator CreateSut()
    {
        var options = Options.Create(new UAuthClientOptions());
        var schedule = new UAuthRefreshSchedule(_tokenStore, options, _clock);

        return new UAuthRefreshCoordinator(_executor.Object, _tokenStore, schedule);
    }

    [Fact]
    public async Task RefreshAsync_ShouldExecuteRefresh()
    {
        var expected = new RefreshResult
        {
            IsSuccess = true,
            Status = 204
        };

        var snapshot = _tokenStore.Capture();

        _executor
            .Setup(x => x.ExecuteAsync(
                UAuthRefreshTrigger.Reactive,
                snapshot))
            .ReturnsAsync(expected);

        var sut = CreateSut();

        var result = await sut.RefreshAsync(
            UAuthRefreshTrigger.Reactive,
            TestContext.Current.CancellationToken);

        result.Should().BeSameAs(expected);

        _executor.Verify(
            x => x.ExecuteAsync(
                UAuthRefreshTrigger.Reactive,
                snapshot),
            Times.Once);
    }

    [Fact]
    public async Task ConcurrentRefreshes_ShouldShareExecution()
    {
        var completion = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        _executor
            .Setup(x => x.ExecuteAsync(
                It.IsAny<UAuthRefreshTrigger>(),
                It.IsAny<UAuthTokenSnapshot>()))
            .Returns(completion.Task);

        var sut = CreateSut();
        var ct = TestContext.Current.CancellationToken;

        var first = sut.RefreshAsync(
            UAuthRefreshTrigger.Reactive, ct);

        var second = sut.RefreshAsync(
            UAuthRefreshTrigger.Proactive, ct);

        var third = sut.RefreshAsync(
            UAuthRefreshTrigger.Background, ct);

        var expected = new RefreshResult
        {
            IsSuccess = true,
            Status = 204
        };

        completion.SetResult(expected);

        var results = await Task.WhenAll(
            first, second, third);

        results.Should().OnlyContain(
            x => ReferenceEquals(x, expected));

        _executor.Verify(
            x => x.ExecuteAsync(
                It.IsAny<UAuthRefreshTrigger>(),
                It.IsAny<UAuthTokenSnapshot>()),
            Times.Once);
    }

    [Fact]
    public async Task CompletedRefresh_ShouldAllowNewExecution()
    {
        _executor
            .Setup(x => x.ExecuteAsync(
                It.IsAny<UAuthRefreshTrigger>(),
                It.IsAny<UAuthTokenSnapshot>()))
            .ReturnsAsync(new RefreshResult
            {
                IsSuccess = true,
                Status = 204
            });

        var sut = CreateSut();
        var ct = TestContext.Current.CancellationToken;

        await sut.RefreshAsync(
            UAuthRefreshTrigger.Reactive, ct);

        await sut.RefreshAsync(
            UAuthRefreshTrigger.Reactive, ct);

        _executor.Verify(
            x => x.ExecuteAsync(
                It.IsAny<UAuthRefreshTrigger>(),
                It.IsAny<UAuthTokenSnapshot>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task CancelledWaiter_ShouldNotCancelSharedRefresh()
    {
        var completion = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        _executor
            .Setup(x => x.ExecuteAsync(
                It.IsAny<UAuthRefreshTrigger>(),
                It.IsAny<UAuthTokenSnapshot>()))
            .Returns(completion.Task);

        var sut = CreateSut();

        using var cts = new CancellationTokenSource();

        var first = sut.RefreshAsync(
            UAuthRefreshTrigger.Reactive,
            cts.Token);

        var second = sut.RefreshAsync(
            UAuthRefreshTrigger.Reactive,
            TestContext.Current.CancellationToken);

        cts.Cancel();

        Func<Task> wait = async () => await first;

        await wait.Should()
            .ThrowAsync<OperationCanceledException>();

        second.IsCompleted.Should().BeFalse();

        completion.SetResult(new RefreshResult
        {
            IsSuccess = true,
            Status = 204
        });

        var result = await second;

        result.IsSuccess.Should().BeTrue();

        _executor.Verify(
            x => x.ExecuteAsync(
                It.IsAny<UAuthRefreshTrigger>(),
                It.IsAny<UAuthTokenSnapshot>()),
            Times.Once);
    }

    [Fact]
    public async Task Reactive_Should_Not_Inherit_Recovery401_From_InFlight_Refresh()
    {
        var recoveryCompletion = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var reactiveResult = new RefreshResult
        {
            IsSuccess = true,
            Status = 204,
            Outcome = RefreshOutcome.Rotated
        };

        _executor
            .Setup(x => x.ExecuteAsync(
                It.IsAny<UAuthRefreshTrigger>(),
                It.IsAny<UAuthTokenSnapshot>()))
            .Returns((
                UAuthRefreshTrigger trigger,
                UAuthTokenSnapshot _) =>
                trigger == UAuthRefreshTrigger.Recovery
                    ? recoveryCompletion.Task
                    : Task.FromResult(reactiveResult));

        var sut = CreateSut();
        var snapshot = _tokenStore.Capture();
        var ct = TestContext.Current.CancellationToken;

        var recovery = sut.RefreshIfCurrentAsync(
            UAuthRefreshTrigger.Recovery,
            snapshot,
            ct);

        var reactive = sut.RefreshIfCurrentAsync(
            UAuthRefreshTrigger.Reactive,
            snapshot,
            ct);

        recoveryCompletion.SetResult(new RefreshResult
        {
            IsSuccess = false,
            Status = 401,
            Outcome = RefreshOutcome.ReauthRequired
        });

        var recoveryResult = await recovery;
        var reactiveResponse = await reactive;

        recoveryResult.Outcome.Should().Be(
            RefreshOutcome.ReauthRequired);

        reactiveResponse.Should().BeSameAs(reactiveResult);

        _executor.Verify(x => x.ExecuteAsync(
            UAuthRefreshTrigger.Reactive,
            snapshot), Times.Once);
    }

    [Fact]
    public async Task New_Generation_Should_Not_Inherit_Old_Refresh_Result()
    {
        _tokenStore.Replace(new AccessToken
        {
            Token = "initial-token",
            Format = TokenFormat.Jwt,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10)
        });

        var original = _tokenStore.Capture();

        var oldCompletion = new TaskCompletionSource<RefreshResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        _executor
            .Setup(x => x.ExecuteAsync(
                It.IsAny<UAuthRefreshTrigger>(),
                It.IsAny<UAuthTokenSnapshot>()))
            .Returns((
                UAuthRefreshTrigger _,
                UAuthTokenSnapshot snapshot) =>
            {
                if (snapshot.Generation == original.Generation)
                    return oldCompletion.Task;

                return Task.FromResult(new RefreshResult
                {
                    IsSuccess = true,
                    Status = 204
                });
            });

        var sut = CreateSut();
        var ct = TestContext.Current.CancellationToken;

        var first = sut.RefreshIfCurrentAsync(
            UAuthRefreshTrigger.Reactive,
            original,
            ct);

        _tokenStore.TryRotate(
            original,
            new AccessToken
            {
                Token = "rotated-token",
                Format = TokenFormat.Jwt,
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(20)
            }).Should().BeTrue();

        var updated = _tokenStore.Capture();

        updated.Epoch.Should().Be(original.Epoch);
        updated.Generation.Should().Be(original.Generation + 1);

        var second = sut.RefreshIfCurrentAsync(
            UAuthRefreshTrigger.Reactive,
            updated,
            ct);

        oldCompletion.SetResult(new RefreshResult
        {
            IsSuccess = false,
            ErrorCode = "stale_refresh",
            Outcome = RefreshOutcome.None
        });

        await first;

        var result = await second;

        result.IsSuccess.Should().BeTrue();

        _executor.Verify(x => x.ExecuteAsync(
            UAuthRefreshTrigger.Reactive,
            updated), Times.Once);
    }
}
