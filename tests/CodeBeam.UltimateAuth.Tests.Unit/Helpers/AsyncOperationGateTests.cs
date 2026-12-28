using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;

namespace CodeBeam.UltimateAuth.Tests.Unit.Helpers;

public sealed class AsyncOperationGateTests
{
    private static readonly TimeSpan Deadline = TimeSpan.FromSeconds(5);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ArrivalAndRepeatedReleaseDoNotLoseSignals(bool registerObserverFirst)
    {
        var ct = TestContext.Current.CancellationToken;
        var gate = new AsyncOperationGate("first operation", Deadline);
        var independent = new AsyncOperationGate("second operation", Deadline);
        var observed = registerObserverFirst ? gate.WaitUntilReachedAsync(ct) : null;
        var operation = gate.ReachAsync(ct);
        var otherOperation = independent.ReachAsync(ct);

        try
        {
            await (observed ?? gate.WaitUntilReachedAsync(ct));
            Assert.False(operation.IsCompleted);

            gate.Release();
            gate.Release();
            await operation;
            Assert.False(otherOperation.IsCompleted);
        }
        finally
        {
            gate.Release();
            independent.Release();
            await Task.WhenAll(operation, otherOperation);
        }
    }

    [Fact]
    public async Task ReleaseBeforeArrivalRemainsInEffect()
    {
        var ct = TestContext.Current.CancellationToken;
        var gate = new AsyncOperationGate("pre-released operation", Deadline);
        gate.Release();

        await gate.ReachAsync(ct);
        await gate.WaitUntilReachedAsync(ct);
    }

    [Fact]
    public async Task CancellationUnblocksPausedOperation()
    {
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var gate = new AsyncOperationGate("cancelled operation", Deadline);
        var operation = gate.ReachAsync(cancellation.Token);
        await cancellation.CancelAsync();

        var exception = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => operation);
        Assert.Equal(cancellation.Token, exception.CancellationToken);
    }

    [Theory]
    [InlineData(true, "arrival")]
    [InlineData(false, "release")]
    public async Task TimeoutIdentifiesBoundaryAndMissingSignal(bool waitForArrival, string expected)
    {
        var ct = TestContext.Current.CancellationToken;
        var gate = new AsyncOperationGate("staged database write", TimeSpan.FromMilliseconds(75));
        var exception = await Assert.ThrowsAsync<TimeoutException>(() =>
            waitForArrival ? gate.WaitUntilReachedAsync(ct) : gate.ReachAsync(ct));

        Assert.Contains("staged database write", exception.Message);
        Assert.Contains(expected, exception.Message);
    }

    [Fact]
    public async Task FailureCleanupJoinsOperationAndRetainsBothExceptions()
    {
        var ct = TestContext.Current.CancellationToken;
        var gate = new AsyncOperationGate("staged mutation", Deadline);
        var cleanupFailure = new InvalidOperationException("worker failed after release");
        var primary = new InvalidOperationException("assertion failed while mutation was staged");

        async Task MutateAsync()
        {
            await gate.ReachAsync(ct);
            throw cleanupFailure;
        }

        async Task RunScenarioAsync()
        {
            var worker = MutateAsync();
            Exception? failure = null;
            try
            {
                await gate.WaitUntilReachedAsync(ct);
                throw primary;
            }
            catch (Exception ex)
            {
                failure = ex;
                throw;
            }
            finally
            {
                gate.Release();
                await TestOperation.DrainAsync(worker, "mutation", Deadline, failure);
                Assert.True(worker.IsCompleted);
            }
        }

        var thrown = await Assert.ThrowsAsync<InvalidOperationException>(RunScenarioAsync);
        Assert.Same(primary, thrown);
        Assert.Contains(nameof(RunScenarioAsync), thrown.StackTrace);
        var diagnostics = Assert.IsType<AggregateException>(thrown.Data["Failure while draining mutation"]);
        Assert.Same(cleanupFailure, Assert.Single(diagnostics.InnerExceptions));
    }

    [Fact]
    public async Task DrainTimeoutIdentifiesOutstandingOperation()
    {
        var worker = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            var error = await Assert.ThrowsAsync<TimeoutException>(() =>
                TestOperation.DrainAsync(worker.Task, "unresponsive worker", TimeSpan.FromMilliseconds(75)));
            Assert.Contains("unresponsive worker", error.Message);
            Assert.Contains("still running", error.Message);
        }
        finally
        {
            worker.SetResult();
            await worker.Task;
        }
    }
}
