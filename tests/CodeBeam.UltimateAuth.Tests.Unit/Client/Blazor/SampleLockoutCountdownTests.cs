using System.Reflection;
using System.Threading.Channels;
using Bunit;
using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Blazor;
using CodeBeam.UltimateAuth.Sample.Shared.Hub.Components.Page;
using CodeBeam.UltimateAuth.Sample.Shared.Components.Page;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using TestContext = Xunit.TestContext;

namespace CodeBeam.UltimateAuth.Tests.Unit.Client.Blazor;

public sealed class SampleLockoutCountdownTests : BunitContext
{
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(5);

    [Fact]
    public async Task CountdownReportsProgressAndCompletesAtTheServerDeadline()
    {
        var host = Render<RendererHost>();
        var time = new ManualCountdownTime();
        var countdown = new SampleLockoutCountdown(time);
        var updates = Channel.CreateUnbounded<(TimeSpan Remaining, double Progress)>();

        await host.InvokeAsync(() =>
        {
            countdown.Start(time.GetUtcNow().AddSeconds(2),
                () => updates.Writer.TryWrite((countdown.Remaining, countdown.Progress)), NullLogger.Instance);
            Assert.Equal(TimeSpan.FromSeconds(2), countdown.Remaining);
        });

        var timer = await time.NextTimerAsync();
        await host.InvokeAsync(() => time.Advance(timer, 1));
        Assert.Equal((TimeSpan.FromSeconds(1), 50d), await ReadAsync(updates.Reader));

        await host.InvokeAsync(() => time.Advance(timer, 1));
        Assert.Equal((TimeSpan.Zero, 0d), await ReadAsync(updates.Reader));
        await timer.Disposed.WaitAsync(TestTimeout, TestContext.Current.CancellationToken);
        await host.InvokeAsync(() => countdown.DisposeAsync().AsTask());
    }

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    public async Task ReplacementDrainsPreviousRunAndOnlyUpdatesTheLatestGeneration(int replacements)
    {
        var host = Render<RendererHost>();
        var time = new ManualCountdownTime();
        var countdown = new SampleLockoutCountdown(time);
        var updates = Channel.CreateUnbounded<int>();
        var logger = new CapturingLogger();

        await host.InvokeAsync(() =>
        {
            countdown.Start(time.GetUtcNow().AddMinutes(1), () => updates.Writer.TryWrite(0), logger);
        });
        var first = await time.NextTimerAsync();

        await host.InvokeAsync(() =>
        {
            for (var i = 1; i <= replacements; i++)
            {
                var generation = i;
                countdown.Start(time.GetUtcNow().AddMinutes(1),
                    () => updates.Writer.TryWrite(generation), logger);
            }

            // Keep the single replacement waiting on cancellation. For the rapid
            // case, also model an old tick arriving after replacement was requested.
            if (replacements > 1)
                first.Tick();
        });

        var latest = await time.NextTimerAsync();
        Assert.True(first.Disposed.IsCompletedSuccessfully);
        await host.InvokeAsync(() => time.Advance(latest, 1));
        Assert.Equal(replacements, await ReadAsync(updates.Reader));
        Assert.False(updates.Reader.TryRead(out _));

        await host.InvokeAsync(() => countdown.DisposeAsync().AsTask());
        Assert.True(latest.Disposed.IsCompletedSuccessfully);
        Assert.False(logger.Errors.Reader.TryRead(out _));
    }

    [Fact]
    public async Task DisposalDrainsTheActiveTimerAndRejectsLaterUpdates()
    {
        var host = Render<RendererHost>();
        var time = new ManualCountdownTime();
        var countdown = new SampleLockoutCountdown(time);
        var logger = new CapturingLogger();
        var updates = 0;
        await host.InvokeAsync(() =>
        {
            countdown.Start(time.GetUtcNow().AddMinutes(1), () => updates++, logger);
        });
        var timer = await time.NextTimerAsync();

        await host.InvokeAsync(() => countdown.DisposeAsync().AsTask());
        Assert.True(timer.Disposed.IsCompletedSuccessfully);
        await host.InvokeAsync(() =>
        {
            timer.Tick();
            countdown.Start(time.GetUtcNow().AddMinutes(1), () => updates++, logger);
        });

        Assert.Equal(0, updates);
        Assert.False(logger.Errors.Reader.TryRead(out _));
    }

    [Theory]
    [InlineData(typeof(SampleLogin), false)]
    [InlineData(typeof(SampleLogin), true)]
    [InlineData(typeof(SamplePkceLogin), false)]
    [InlineData(typeof(SamplePkceLogin), true)]
    [InlineData(typeof(SampleHubHome), false)]
    [InlineData(typeof(SampleHubHome), true)]
    public async Task PageDisposalStopsPendingCountdownAndUnsubscribes(Type componentType, bool asyncDisposal)
    {
        var host = Render<RendererHost>();
        var page = (UAuthComponentBase)Activator.CreateInstance(componentType)!;
        var state = UAuthState.Anonymous();
        const BindingFlags InstanceMember = BindingFlags.Instance | BindingFlags.NonPublic;
        var subscription = typeof(UAuthState).GetField(nameof(UAuthState.Changed), InstanceMember)!;
        var countdown = (SampleLockoutCountdown)componentType
            .GetField("_lockoutCountdown", InstanceMember)!.GetValue(page)!;

        await host.InvokeAsync(async () =>
        {
            var componentBase = typeof(UAuthComponentBase);
            componentBase.GetProperty("AuthState", InstanceMember)!.SetValue(page, state);
            componentBase.GetProperty("Navigation", InstanceMember)!.SetValue(
                page, Services.GetRequiredService<NavigationManager>());
            componentBase.GetMethod("OnParametersSet", InstanceMember)!.Invoke(page, null);
            Assert.NotNull(subscription.GetValue(state));

            countdown.Start(DateTimeOffset.UtcNow.AddMinutes(1), () => { }, NullLogger.Instance);
            if (asyncDisposal)
                await ((IAsyncDisposable)page).DisposeAsync();
            else
                page.Dispose();
            Assert.Null(subscription.GetValue(state));

            var stopped = countdown.Remaining;
            countdown.Start(DateTimeOffset.UtcNow.AddHours(1), () => { }, NullLogger.Instance);
            Assert.Equal(stopped, countdown.Remaining);
        }).WaitAsync(TestTimeout, TestContext.Current.CancellationToken);

        await host.InvokeAsync(() => ((IAsyncDisposable)page).DisposeAsync().AsTask())
            .WaitAsync(TestTimeout, TestContext.Current.CancellationToken);
        Assert.Null(subscription.GetValue(state));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DisposalJoinsFaultingCancellationCallbacksEvenDuringReplacement(bool replaceFirst)
    {
        var host = Render<RendererHost>();
        var time = new ManualCountdownTime();
        var logger = new CapturingLogger();
        var registered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        var failure = new InvalidOperationException("Cancellation callback failed.");
        var updates = 0;
        var callbackCount = 0;
        var countdown = new SampleLockoutCountdown(time, (timer, token) =>
        {
            // Register before the timer wait so its cancellation can complete first.
            token.UnsafeRegister(_ =>
            {
                Interlocked.Increment(ref callbackCount);
                entered.TrySetResult();
                Assert.True(release.Wait(TestTimeout));
                throw failure;
            }, null);
            var wait = timer.WaitForNextTickAsync(token);
            registered.TrySetResult();
            return wait;
        });

        var ct = TestContext.Current.CancellationToken;
        await host.InvokeAsync(() =>
            countdown.Start(time.GetUtcNow().AddMinutes(1), () => updates++, logger));
        var timer = await time.NextTimerAsync();
        await registered.Task.WaitAsync(TestTimeout, ct);

        Task? disposal = null;
        try
        {
            await host.InvokeAsync(() =>
            {
                if (replaceFirst)
                    countdown.Start(time.GetUtcNow().AddMinutes(2), () => updates++, logger);
                else
                    countdown.Dispose();
            });
            await entered.Task.WaitAsync(TestTimeout, ct);
            await timer.Disposed.WaitAsync(TestTimeout, ct);

            await host.InvokeAsync(() =>
            {
                countdown.Dispose();
                disposal = countdown.DisposeAsync().AsTask();
                Assert.False(disposal.IsCompleted);
                Assert.Same(disposal, countdown.DisposeAsync().AsTask());
            });
        }
        finally
        {
            release.Set();
        }

        await disposal!.WaitAsync(TestTimeout, ct);
        var error = await ReadAsync(logger.Errors.Reader);
        Assert.Contains(failure, Assert.IsType<AggregateException>(error).Flatten().InnerExceptions);
        Assert.Equal(1, callbackCount);
        Assert.Equal(0, updates);
        Assert.False(time.HasPendingTimer);
        Assert.False(logger.Errors.Reader.TryRead(out _));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UnexpectedCallbackFailuresAreObservedAndDisposeTheTimer(bool unexpectedCancellation)
    {
        var host = Render<RendererHost>();
        var time = new ManualCountdownTime();
        var countdown = new SampleLockoutCountdown(time);
        var logger = new CapturingLogger();
        Exception failure = unexpectedCancellation
            ? new OperationCanceledException("Not cancelled by the countdown.")
            : new InvalidOperationException("Unexpected update failure.");

        await host.InvokeAsync(() =>
        {
            countdown.Start(time.GetUtcNow().AddMinutes(1), () => throw failure, logger);
        });
        var timer = await time.NextTimerAsync();

        await host.InvokeAsync(() => time.Advance(timer, 1));
        Assert.Same(failure, await ReadAsync(logger.Errors.Reader));
        await timer.Disposed.WaitAsync(TestTimeout, TestContext.Current.CancellationToken);
        await host.InvokeAsync(() => countdown.DisposeAsync().AsTask());
    }

    private static Task<T> ReadAsync<T>(ChannelReader<T> reader) =>
        reader.ReadAsync(TestContext.Current.CancellationToken).AsTask()
            .WaitAsync(TestTimeout, TestContext.Current.CancellationToken);

    private sealed class RendererHost : ComponentBase;

    private sealed class ManualCountdownTime : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.UnixEpoch;
        private readonly Channel<ManualTimer> _timers = Channel.CreateUnbounded<ManualTimer>();

        public override DateTimeOffset GetUtcNow() => _now;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new ManualTimer(callback, state);
            _timers.Writer.TryWrite(timer);
            return timer;
        }

        public Task<ManualTimer> NextTimerAsync() => ReadAsync(_timers.Reader);
        public bool HasPendingTimer => _timers.Reader.TryPeek(out _);

        public void Advance(ManualTimer timer, int seconds)
        {
            _now = _now.AddSeconds(seconds);
            timer.Tick();
        }
    }

    private sealed class ManualTimer(TimerCallback callback, object? state) : ITimer
    {
        private readonly TaskCompletionSource _disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task Disposed => _disposed.Task;
        public void Tick() => callback(state);
        public bool Change(TimeSpan dueTime, TimeSpan period) => true;
        public void Dispose() => _disposed.TrySetResult();
        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }

    private sealed class CapturingLogger : ILogger
    {
        public Channel<Exception> Errors { get; } = Channel.CreateUnbounded<Exception>();
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state,
            Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (exception is not null)
                Errors.Writer.TryWrite(exception);
        }
    }
}
