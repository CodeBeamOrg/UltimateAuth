using Microsoft.Extensions.Logging;

namespace CodeBeam.UltimateAuth.Sample.Shared.Components.Page;

// Start, updates and disposal run on the component's renderer dispatcher.
internal sealed class SampleLockoutCountdown(TimeProvider? timeProvider = null) : IAsyncDisposable
{
    private readonly TimeProvider _timeProvider = timeProvider ?? TimeProvider.System;
    private Run? _current;
    private Task? _disposal;

    public TimeSpan Start(DateTimeOffset until, Action<TimeSpan, double> update, ILogger logger)
    {
        if (_disposal is not null)
            return TimeSpan.Zero;

        var duration = until - _timeProvider.GetUtcNow();
        var previous = _current;
        var run = new Run();
        _current = run;
        run.Completion = RunAsync(run, previous, until, duration, update, logger);
        return duration > TimeSpan.Zero ? duration : TimeSpan.Zero;
    }

    private async Task RunAsync(
        Run run, Run? previous, DateTimeOffset until, TimeSpan duration,
        Action<TimeSpan, double> update, ILogger logger)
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
            while (await timer.WaitForNextTickAsync(run.Source.Token) && ReferenceEquals(_current, run))
            {
                var remaining = until - _timeProvider.GetUtcNow();
                if (remaining <= TimeSpan.Zero)
                {
                    update(TimeSpan.Zero, 0);
                    return;
                }

                var progress = Math.Clamp(remaining.TotalSeconds / duration.TotalSeconds * 100, 0, 100);
                update(remaining, progress);
            }
        }
        catch (OperationCanceledException) when (run.Source.IsCancellationRequested)
        {
            // Replaced or disposed by the component.
        }
        catch (Exception exception)
        {
            logger.LogError(exception, "The sample lockout countdown stopped unexpectedly.");
        }
        finally
        {
            run.Finished = true;
            try
            {
                // Cancellation callbacks must finish before the run releases its source.
                if (run.Cancellation is not null)
                    await run.Cancellation;
            }
            catch (Exception exception)
            {
                logger.LogError(exception, "A sample lockout countdown cancellation callback failed.");
            }
            finally
            {
                run.Source.Dispose();
                if (ReferenceEquals(_current, run))
                    _current = null;
            }
        }
    }

    public ValueTask DisposeAsync()
    {
        if (_disposal is null)
        {
            var current = _current;
            _current = null;
            _disposal = current?.StopAsync() ?? Task.CompletedTask;
        }

        return new ValueTask(_disposal);
    }

    private sealed class Run
    {
        public CancellationTokenSource Source { get; } = new();
        public Task Completion { get; set; } = Task.CompletedTask;
        public Task? Cancellation { get; private set; }
        public bool Finished { get; set; }

        public Task StopAsync()
        {
            if (!Finished)
                Cancellation ??= Source.CancelAsync();

            return Completion;
        }
    }
}
