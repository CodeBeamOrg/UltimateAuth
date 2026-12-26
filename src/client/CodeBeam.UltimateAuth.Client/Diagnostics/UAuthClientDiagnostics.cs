using CodeBeam.UltimateAuth.Client.Infrastructure;

namespace CodeBeam.UltimateAuth.Client.Diagnostics;

/// <summary>
/// Represents diagnostic information for the UAuth client, tracking its lifecycle events and refresh attempts.
/// </summary>
public sealed class UAuthClientDiagnostics
{
    private int _terminatedCount;
    private long _nextAutomaticRefreshTicks;

    private readonly UAuthRefreshSchedule? _refreshSchedule;

    /// <summary>Creates a diagnostics instance without a refresh schedule.</summary>
    public UAuthClientDiagnostics()
    {
    }

    internal UAuthClientDiagnostics(UAuthRefreshSchedule refreshSchedule)
    {
        _refreshSchedule = refreshSchedule;
    }

    /// <summary>
    /// Gets the time at which the current authentication becomes eligible for a scheduled refresh.
    /// <br/><br/>
    /// This does not represent a scheduled background request and does not include temporary refresh backoff.
    /// </summary>
    public DateTimeOffset? NextRefreshEligibleAt => _refreshSchedule?.GetNextRefreshEligibleAt();

    /// <summary>
    /// Occurs when any diagnostic information changes, allowing subscribers to react to updates in the client's state.
    /// </summary>
    public event Action? Changed;

    /// <summary>
    /// Gets the timestamp when the client was started, or null if it has not been started yet.
    /// </summary>
    public DateTimeOffset? StartedAt { get; private set; }

    /// <summary>
    /// Gets the timestamp when the client was stopped, or null if it has not been stopped yet.
    /// </summary>
    public DateTimeOffset? StoppedAt { get; private set; }

    /// <summary>
    /// Gets the timestamp when the client was terminated, or null if it has not been terminated yet.
    /// </summary>
    public DateTimeOffset? TerminatedAt { get; private set; }


    /// <summary>
    /// Gets a value indicating whether the client is currently running, which is true if it has been started and has not been stopped or terminated.
    /// </summary>
    public bool IsRunning => StartedAt is not null && !IsStopped && !IsTerminated;

    /// <summary>
    /// Gets a value indicating whether the client has been stopped, which is true if it has a non-null StoppedAt timestamp.
    /// </summary>
    public bool IsStopped => StoppedAt is not null;

    /// <summary>
    /// Gets a value indicating whether the client has been terminated, which is true if it has a non-null TerminatedAt timestamp.
    /// </summary>
    public bool IsTerminated { get; private set; }


    /// <summary>
    /// Gets the reason for the client's termination, or null if it has not been terminated.
    /// This provides context for why the client was terminated, such as due to an error or a manual stop request.
    /// </summary>
    public CoordinatorTerminationReason? TerminationReason { get; private set; }

    /// <summary>
    /// Gets the total number of times the client has been terminated, which is incremented each time the MarkTerminated method is called.
    /// </summary>
    public int TerminatedCount => _terminatedCount;


    /// <summary>
    /// Gets the total number of times the client has been started and stopped, which are incremented each time the MarkStarted and MarkStopped methods are called, respectively.
    /// </summary>
    public int StartCount { get; private set; }

    /// <summary>
    /// Gets the total number of times the client has been stopped, which is incremented each time the MarkStopped method is called.
    /// </summary>
    public int StopCount { get; private set; }


    private int _manualRefreshCount;
    private int _backgroundRefreshCount;
    private int _proactiveRefreshCount;
    private int _reactiveRefreshCount;
    private int _recoveryRefreshCount;

    /// <summary>
    /// Gets the number of manually initiated refresh transport attempts.
    /// </summary>
    public int ManualRefreshCount => Volatile.Read(ref _manualRefreshCount);

    /// <summary>
    /// Gets the number of background refresh transport attempts.
    /// </summary>
    public int BackgroundRefreshCount => Volatile.Read(ref _backgroundRefreshCount);

    /// <summary>
    /// Gets the number of proactive refresh transport attempts.
    /// </summary>
    public int ProactiveRefreshCount => Volatile.Read(ref _proactiveRefreshCount);

    /// <summary>
    /// Gets the number of reactive refresh transport attempts.
    /// </summary>
    public int ReactiveRefreshCount => Volatile.Read(ref _reactiveRefreshCount);

    /// <summary>
    /// Gets the number of initial authentication recovery refresh transport attempts.
    /// </summary>
    public int RecoveryRefreshCount => Volatile.Read(ref _recoveryRefreshCount);

    /// <summary>
    /// Gets the combined number of background, proactive and reactive refresh transport attempts.
    /// </summary>
    public int AutomaticRefreshCount =>
        BackgroundRefreshCount +
        ProactiveRefreshCount +
        ReactiveRefreshCount;

    /// <summary>
    /// Gets the total number of refresh transport attempts.
    /// </summary>
    public int RefreshAttemptCount =>
        ManualRefreshCount +
        AutomaticRefreshCount +
        RecoveryRefreshCount;


    /// <summary>
    /// Gets the total number of refresh attempts that resulted in a "touched" state, which is incremented each time the MarkRefreshTouched method is called.
    /// </summary>
    public int RefreshTouchedCount { get; private set; }

    /// <summary>
    /// Gets the total number of refresh attempts that resulted in a "rotated" state, which is incremented each time the MarkRefreshRotated method is called.
    /// </summary>
    public int RefreshRotatedCount { get; private set; }

    /// <summary>
    /// Gets the total number of refresh attempts that resulted in a "no operation" state, which is incremented each time the MarkRefreshNoOp method is called.
    /// </summary>
    public int RefreshNoOpCount { get; private set; }

    /// <summary>
    /// Gets the total number of refresh attempts that required reauthentication, which is incremented each time the MarkRefreshReauthRequired method is called.
    /// </summary>
    public int RefreshReauthRequiredCount { get; private set; }

    /// <summary>
    /// Gets the total number of successful refresh attempts, which is incremented each time the MarkRefreshSuccess method is called.
    /// </summary>
    public int RefreshSuccessCount { get; private set; }

    /// <summary>
    /// Gets the total duration for which the client has been running, calculated as the difference between the StartedAt timestamp and either the StoppedAt or TerminatedAt timestamp, or the current time if the client is still running. Returns null if the client has not been started yet.
    /// </summary>
    public TimeSpan? RunningDuration =>
        StartedAt is null
            ? null
            : (IsStopped || IsTerminated
                ? (StoppedAt ?? TerminatedAt) - StartedAt
                : DateTimeOffset.UtcNow - StartedAt);

    /// <summary>
    /// Gets the next scheduled automatic refresh attempt.
    /// Null when no attempt is currently scheduled.
    /// </summary>
    public DateTimeOffset? NextAutomaticRefreshAt
    {
        get
        {
            var ticks = Interlocked.Read(ref _nextAutomaticRefreshTicks);
            return ticks == 0 ? null : new DateTimeOffset(ticks, TimeSpan.Zero);
        }
    }

    internal void MarkStarted()
    {
        StartedAt = DateTimeOffset.UtcNow;
        StoppedAt = null;
        IsTerminated = false;
        TerminationReason = null;

        StartCount++;
        Changed?.Invoke();
    }

    internal void MarkStopped()
    {
        StoppedAt = DateTimeOffset.UtcNow;
        StopCount++;
        Interlocked.Exchange(ref _nextAutomaticRefreshTicks, 0);
        Changed?.Invoke();
    }

    internal void MarkRefreshAttempt(UAuthRefreshTrigger trigger)
    {
        switch (trigger)
        {
            case UAuthRefreshTrigger.Manual:
                Interlocked.Increment(ref _manualRefreshCount);
                break;

            case UAuthRefreshTrigger.Background:
                Interlocked.Increment(ref _backgroundRefreshCount);
                break;

            case UAuthRefreshTrigger.Proactive:
                Interlocked.Increment(ref _proactiveRefreshCount);
                break;

            case UAuthRefreshTrigger.Reactive:
                Interlocked.Increment(ref _reactiveRefreshCount);
                break;

            case UAuthRefreshTrigger.Recovery:
                Interlocked.Increment(ref _recoveryRefreshCount);
                break;

            default:
                throw new ArgumentOutOfRangeException(nameof(trigger));
        }

        Changed?.Invoke();
    }

    internal void MarkRefreshTouched()
    {
        RefreshTouchedCount++;
        Changed?.Invoke();
    }

    internal void MarkRefreshRotated()
    {
        RefreshRotatedCount++;
        Changed?.Invoke();
    }

    internal void MarkRefreshNoOp()
    {
        RefreshNoOpCount++;
        Changed?.Invoke();
    }

    internal void MarkRefreshReauthRequired()
    {
        RefreshReauthRequiredCount++;
        Changed?.Invoke();
    }

    internal void MarkRefreshSuccess()
    {
        RefreshSuccessCount++;
        Changed?.Invoke();
    }

    internal void MarkTerminated(CoordinatorTerminationReason reason)
    {
        IsTerminated = true;
        TerminatedAt = DateTimeOffset.UtcNow;
        TerminationReason = reason;
        Interlocked.Exchange(ref _nextAutomaticRefreshTicks, 0);
        Interlocked.Increment(ref _terminatedCount);
        Changed?.Invoke();
    }

    internal void SetNextAutomaticRefresh(DateTimeOffset? scheduledAt)
    {
        var ticks = scheduledAt?.UtcTicks ?? 0;
        var previous = Interlocked.Exchange(ref _nextAutomaticRefreshTicks, ticks);

        if (previous != ticks)
            Changed?.Invoke();
    }
}
