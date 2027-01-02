using Microsoft.Extensions.Logging;
using System.Diagnostics.CodeAnalysis;

namespace CodeBeam.UltimateAuth.Sample.Shared.Components.Page;

// Start, updates and disposal run on the component's renderer dispatcher.
internal sealed class SampleLockoutCountdown(
    TimeProvider? timeProvider = null,
    Func<PeriodicTimer, CancellationToken, ValueTask<bool>>? waitForTick = null) : IDisposable, IAsyncDisposable
{
    private readonly TimeProvider _timeProvider = timeProvider ?? TimeProvider.System;
    private readonly Func<PeriodicTimer, CancellationToken, ValueTask<bool>> _waitForTick =
        waitForTick ?? ((timer, token) => timer.WaitForNextTickAsync(token));
    private Run? _current;
    private Task? _disposal;

    public TimeSpan Remaining { get; private set; }
    public bool IsLocked => Remaining > TimeSpan.Zero;
    public double Progress { get; private set; }

    public void Start(DateTimeOffset until, Action update, ILogger logger)
    {
        if (_disposal is not null)
            return;

        var duration = until - _timeProvider.GetUtcNow();
        Remaining = duration > TimeSpan.Zero ? duration : TimeSpan.Zero;
        Progress = IsLocked ? 100 : 0;
        var previous = _current;
        var run = new Run();
        _current = run;
        run.Completion = RunAsync(run, previous, until, duration, update, logger);
    }

    private async Task RunAsync(
        Run run, Run? previous, DateTimeOffset until, TimeSpan duration,
        Action update, ILogger logger)
    {
        try
        {
            // Publish the task before a timer update can re-enter the component.
            await Task.Yield();

            if (previous is not null)
                await previous.StopAsync();

            if (!ReferenceEquals(_current, run) || duration <= TimeSpan.Zero)
                return;

            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1), _timeProvider);
            while (await _waitForTick(timer, run.Token) && ReferenceEquals(_current, run))
            {
                var remaining = until - _timeProvider.GetUtcNow();
                Remaining = remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero;
                Progress = Math.Clamp(Remaining.TotalSeconds / duration.TotalSeconds * 100, 0, 100);
                update();
                if (!IsLocked)
                    return;
            }
        }
        catch (OperationCanceledException exception)
            when (run.Token.IsCancellationRequested && exception.CancellationToken == run.Token)
        {
            // Replaced or disposed by the component.
        }
        catch (Exception exception)
        {
            ReportFailure(logger, exception, "The sample lockout countdown stopped unexpectedly.");
        }
        finally
        {
            try
            {
                await run.FinishAsync(logger);
            }
            finally
            {
                if (ReferenceEquals(_current, run))
                    _current = null;
            }
        }
    }

    [MemberNotNull(nameof(_disposal))]
    public void Dispose()
    {
        if (_disposal is null)
        {
            var current = _current;
            _current = null;
            _disposal = current?.StopAsync() ?? Task.CompletedTask;
        }
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return new ValueTask(_disposal);
    }

    private static void ReportFailure(ILogger logger, Exception exception, string message)
    {
        try
        {
            logger.LogError(exception, "{CountdownFailure}", message);
        }
        catch (Exception loggingFailure)
        {
            // A failing logging provider must not fault the owned teardown task.
            System.Diagnostics.Debug.WriteLine(loggingFailure);
        }
    }

    private sealed class Run
    {
        private readonly CancellationTokenSource _source = new();
        private Task? _callbacks;
        private bool _finalizing;

        public CancellationToken Token => _source.Token;
        public Task Completion { get; set; } = Task.CompletedTask;

        public Task StopAsync()
        {
            if (!_finalizing)
                _callbacks ??= _source.CancelAsync();

            return Completion;
        }

        public async Task FinishAsync(ILogger logger)
        {
            // Both transitions run on the renderer. Once finalization starts, a
            // later stop only joins Completion and cannot touch the source.
            _finalizing = true;
            try
            {
                if (_callbacks is not null)
                    await _callbacks;
            }
            catch (Exception exception)
            {
                ReportFailure(logger, exception, "A sample lockout countdown cancellation callback failed.");
            }
            finally
            {
                _source.Dispose();
            }
        }
    }
}
