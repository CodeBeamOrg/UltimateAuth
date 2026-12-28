using CodeBeam.UltimateAuth.Tests.Infrastructure.Time;

namespace CodeBeam.UltimateAuth.Tests.Integration.SharedInfrastructure;

public sealed class ManualClockTests
{
    private static readonly DateTimeOffset Epoch = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public void StartsAtEpochAndSupportsSetAdvanceAndReset()
    {
        var clock = new ManualClock();
        Assert.Equal(Epoch, clock.UtcNow);

        var local = new DateTimeOffset(2031, 6, 15, 10, 0, 0, TimeSpan.FromHours(3));
        clock.Set(local);
        Assert.Equal(local.ToUniversalTime(), clock.UtcNow);
        Assert.Equal(TimeSpan.Zero, clock.UtcNow.Offset);

        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.Equal(local.ToUniversalTime().AddMinutes(5), clock.UtcNow);

        clock.Reset();
        Assert.Equal(Epoch, clock.UtcNow);
        Assert.Equal(TimeSpan.Zero, clock.UtcNow.Offset);
    }

    [Fact]
    public void RejectsNegativeAdvancementAndKeepsInstancesIndependent()
    {
        var first = new ManualClock();
        var second = new ManualClock();
        first.Advance(TimeSpan.FromDays(1));

        Assert.Throws<ArgumentOutOfRangeException>(() => first.Advance(TimeSpan.FromTicks(-1)));

        Assert.Equal(Epoch.AddDays(1), first.UtcNow);
        Assert.Equal(Epoch, second.UtcNow);
    }

    [Fact]
    public async Task ConcurrentAdvancesDoNotLoseUpdates()
    {
        const int workers = 8;
        const int advancesPerWorker = 500;
        var clock = new ManualClock();
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var tasks = Enumerable.Range(0, workers).Select(async _ =>
        {
            await start.Task;
            for (var elapsed = 0; elapsed < advancesPerWorker; elapsed++)
                clock.Advance(TimeSpan.FromTicks(1));
        }).ToArray();

        start.SetResult();
        await Task.WhenAll(tasks);
        Assert.Equal(Epoch.AddTicks(workers * advancesPerWorker), clock.UtcNow);
    }
}
