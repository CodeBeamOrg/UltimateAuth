namespace CodeBeam.UltimateAuth.Tests.Unit.Helpers;

public sealed class TestClockTests
{
    [Fact]
    public void DefaultClockHasDeterministicIndependentState()
    {
        var first = new TestClock();
        var second = new TestClock();
        var initial = new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

        Assert.Equal(initial, first.UtcNow);
        first.Advance(TimeSpan.FromMinutes(1));
        Assert.Equal(initial.AddMinutes(1), first.UtcNow);
        Assert.Equal(initial, second.UtcNow);
    }

    [Fact]
    public void ExplicitOffsetAndRollbackArePreserved()
    {
        var supplied = new DateTimeOffset(2027, 1, 1, 12, 0, 0, TimeSpan.FromHours(3));
        var clock = new TestClock();
        clock.Set(supplied);
        clock.Advance(TimeSpan.FromMinutes(-1));

        Assert.Equal(supplied.AddMinutes(-1), clock.UtcNow);
        Assert.Equal(supplied.Offset, clock.UtcNow.Offset);
    }
}
