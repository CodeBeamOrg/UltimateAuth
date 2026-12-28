using CodeBeam.UltimateAuth.Core.Abstractions;

namespace CodeBeam.UltimateAuth.Tests.Unit.Helpers;

internal sealed class TestClock : IClock
{
    private static readonly DateTimeOffset InitialTime = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
    private DateTimeOffset _utcNow;

    public TestClock(DateTimeOffset? initial = null)
    {
        _utcNow = initial ?? InitialTime;
    }

    public DateTimeOffset UtcNow => _utcNow;

    public void Advance(TimeSpan duration)
    {
        _utcNow = _utcNow.Add(duration);
    }

    public void Set(DateTimeOffset time)
    {
        _utcNow = time;
    }
}
