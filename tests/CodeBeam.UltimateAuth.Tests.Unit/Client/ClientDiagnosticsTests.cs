using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Diagnostics;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class ClientDiagnosticsTests
{
    // --------------------------------------------------------
    // Initial state
    // --------------------------------------------------------

    [Fact]
    public void InitialState_ShouldBeEmpty()
    {
        var diagnostics = new UAuthClientDiagnostics();

        Assert.Null(diagnostics.StartedAt);
        Assert.Null(diagnostics.StoppedAt);
        Assert.Null(diagnostics.TerminatedAt);
        Assert.Null(diagnostics.TerminationReason);
        Assert.Null(diagnostics.RunningDuration);

        Assert.False(diagnostics.IsRunning);
        Assert.False(diagnostics.IsStopped);
        Assert.False(diagnostics.IsTerminated);

        Assert.Equal(0, diagnostics.StartCount);
        Assert.Equal(0, diagnostics.StopCount);
        Assert.Equal(0, diagnostics.TerminatedCount);

        Assert.Equal(0, diagnostics.RefreshAttemptCount);
        Assert.Equal(0, diagnostics.ManualRefreshCount);
        Assert.Equal(0, diagnostics.BackgroundRefreshCount);
        Assert.Equal(0, diagnostics.ProactiveRefreshCount);
        Assert.Equal(0, diagnostics.ReactiveRefreshCount);
        Assert.Equal(0, diagnostics.RecoveryRefreshCount);
        Assert.Equal(0, diagnostics.AutomaticRefreshCount);

        Assert.Equal(0, diagnostics.RefreshTouchedCount);
        Assert.Equal(0, diagnostics.RefreshRotatedCount);
        Assert.Equal(0, diagnostics.RefreshNoOpCount);
        Assert.Equal(0, diagnostics.RefreshReauthRequiredCount);
        Assert.Equal(0, diagnostics.RefreshSuccessCount);

        Assert.Null(diagnostics.NextAutomaticRefreshAt);
        Assert.Null(diagnostics.NextRefreshEligibleAt);
    }

    // --------------------------------------------------------
    // Lifecycle
    // --------------------------------------------------------

    [Fact]
    public void MarkStarted_ShouldSetRunningState()
    {
        var diagnostics = new UAuthClientDiagnostics();

        diagnostics.MarkStarted();

        Assert.NotNull(diagnostics.StartedAt);
        Assert.Null(diagnostics.StoppedAt);
        Assert.Equal(1, diagnostics.StartCount);

        Assert.True(diagnostics.IsRunning);
        Assert.False(diagnostics.IsStopped);
        Assert.False(diagnostics.IsTerminated);
    }

    [Fact]
    public void MarkStopped_ShouldClearBackgroundSchedule()
    {
        var diagnostics = new UAuthClientDiagnostics();

        diagnostics.MarkStarted();

        diagnostics.SetNextAutomaticRefresh(
            DateTimeOffset.UtcNow.AddMinutes(5));

        diagnostics.MarkStopped();

        Assert.NotNull(diagnostics.StoppedAt);
        Assert.Equal(1, diagnostics.StopCount);

        Assert.True(diagnostics.IsStopped);
        Assert.False(diagnostics.IsRunning);
        Assert.False(diagnostics.IsTerminated);

        Assert.Null(diagnostics.NextAutomaticRefreshAt);
    }

    [Fact]
    public void MarkTerminated_ShouldSetTerminationState()
    {
        var diagnostics = new UAuthClientDiagnostics();

        diagnostics.MarkStarted();

        diagnostics.SetNextAutomaticRefresh(
            DateTimeOffset.UtcNow.AddMinutes(5));

        diagnostics.MarkTerminated(
            CoordinatorTerminationReason.ReauthRequired);

        Assert.True(diagnostics.IsTerminated);
        Assert.False(diagnostics.IsRunning);

        Assert.NotNull(diagnostics.TerminatedAt);

        Assert.Equal(
            CoordinatorTerminationReason.ReauthRequired,
            diagnostics.TerminationReason);

        Assert.Equal(1, diagnostics.TerminatedCount);
        Assert.Null(diagnostics.NextAutomaticRefreshAt);
    }

    [Fact]
    public void MarkTerminated_ShouldCountRepeatedTerminations()
    {
        var diagnostics = new UAuthClientDiagnostics();

        diagnostics.MarkTerminated(
            CoordinatorTerminationReason.ReauthRequired);

        diagnostics.MarkTerminated(
            CoordinatorTerminationReason.ReauthRequired);

        Assert.True(diagnostics.IsTerminated);
        Assert.Equal(2, diagnostics.TerminatedCount);
    }

    [Fact]
    public void MarkStarted_AfterStop_ShouldRestoreRunningState()
    {
        var diagnostics = new UAuthClientDiagnostics();

        diagnostics.MarkStarted();
        diagnostics.MarkStopped();
        diagnostics.MarkStarted();

        Assert.True(diagnostics.IsRunning);
        Assert.False(diagnostics.IsStopped);
        Assert.False(diagnostics.IsTerminated);

        Assert.Null(diagnostics.StoppedAt);

        Assert.Equal(2, diagnostics.StartCount);
        Assert.Equal(1, diagnostics.StopCount);
    }

    [Fact]
    public void MarkStarted_AfterTermination_ShouldResetTerminationState()
    {
        var diagnostics = new UAuthClientDiagnostics();

        diagnostics.MarkStarted();

        diagnostics.MarkTerminated(
            CoordinatorTerminationReason.ReauthRequired);

        diagnostics.MarkStarted();

        Assert.True(diagnostics.IsRunning);
        Assert.False(diagnostics.IsTerminated);
        Assert.Null(diagnostics.TerminationReason);

        Assert.Equal(2, diagnostics.StartCount);
        Assert.Equal(1, diagnostics.TerminatedCount);
    }

    [Fact]
    public void Restart_ShouldPreserveRefreshCounters()
    {
        var diagnostics = new UAuthClientDiagnostics();

        diagnostics.MarkStarted();

        diagnostics.MarkRefreshAttempt(
            UAuthRefreshTrigger.Background);

        diagnostics.MarkRefreshAttempt(
            UAuthRefreshTrigger.Proactive);

        diagnostics.MarkStopped();
        diagnostics.MarkStarted();

        Assert.Equal(2, diagnostics.RefreshAttemptCount);
        Assert.Equal(1, diagnostics.BackgroundRefreshCount);
        Assert.Equal(1, diagnostics.ProactiveRefreshCount);
    }

    // --------------------------------------------------------
    // Refresh trigger counters
    // --------------------------------------------------------

    [Theory]
    [InlineData(UAuthRefreshTrigger.Manual, 1, 0, 0, 0, 0, 0)]
    [InlineData(UAuthRefreshTrigger.Background, 0, 1, 0, 0, 0, 1)]
    [InlineData(UAuthRefreshTrigger.Proactive, 0, 0, 1, 0, 0, 1)]
    [InlineData(UAuthRefreshTrigger.Reactive, 0, 0, 0, 1, 0, 1)]
    [InlineData(UAuthRefreshTrigger.Recovery, 0, 0, 0, 0, 1, 0)]
    public void MarkRefreshAttempt_ShouldIncrementOnlyMatchingCounter(
        UAuthRefreshTrigger trigger,
        int manual,
        int background,
        int proactive,
        int reactive,
        int recovery,
        int automatic)
    {
        var diagnostics = new UAuthClientDiagnostics();

        diagnostics.MarkRefreshAttempt(trigger);

        Assert.Equal(manual, diagnostics.ManualRefreshCount);
        Assert.Equal(background, diagnostics.BackgroundRefreshCount);
        Assert.Equal(proactive, diagnostics.ProactiveRefreshCount);
        Assert.Equal(reactive, diagnostics.ReactiveRefreshCount);
        Assert.Equal(recovery, diagnostics.RecoveryRefreshCount);
        Assert.Equal(automatic, diagnostics.AutomaticRefreshCount);

        Assert.Equal(1, diagnostics.RefreshAttemptCount);
    }

    [Fact]
    public void AutomaticRefreshCount_ShouldIncludeOnlyAutomaticStrategies()
    {
        var diagnostics = new UAuthClientDiagnostics();

        diagnostics.MarkRefreshAttempt(UAuthRefreshTrigger.Manual);
        diagnostics.MarkRefreshAttempt(UAuthRefreshTrigger.Recovery);

        Assert.Equal(0, diagnostics.AutomaticRefreshCount);
        Assert.Equal(2, diagnostics.RefreshAttemptCount);

        diagnostics.MarkRefreshAttempt(UAuthRefreshTrigger.Background);
        diagnostics.MarkRefreshAttempt(UAuthRefreshTrigger.Proactive);
        diagnostics.MarkRefreshAttempt(UAuthRefreshTrigger.Reactive);

        Assert.Equal(3, diagnostics.AutomaticRefreshCount);
        Assert.Equal(5, diagnostics.RefreshAttemptCount);
    }

    [Fact]
    public void RefreshAttemptCount_ShouldIncludeAllTriggers()
    {
        var diagnostics = new UAuthClientDiagnostics();

        foreach (var trigger in Enum.GetValues<UAuthRefreshTrigger>())
        {
            diagnostics.MarkRefreshAttempt(trigger);
            diagnostics.MarkRefreshAttempt(trigger);
        }

        Assert.Equal(2, diagnostics.ManualRefreshCount);
        Assert.Equal(2, diagnostics.BackgroundRefreshCount);
        Assert.Equal(2, diagnostics.ProactiveRefreshCount);
        Assert.Equal(2, diagnostics.ReactiveRefreshCount);
        Assert.Equal(2, diagnostics.RecoveryRefreshCount);

        Assert.Equal(6, diagnostics.AutomaticRefreshCount);
        Assert.Equal(10, diagnostics.RefreshAttemptCount);
    }

    [Fact]
    public void MarkRefreshAttempt_InvalidTrigger_ShouldThrow()
    {
        var diagnostics = new UAuthClientDiagnostics();

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            diagnostics.MarkRefreshAttempt(
                (UAuthRefreshTrigger)999));

        Assert.Equal(0, diagnostics.RefreshAttemptCount);
        Assert.Equal(0, diagnostics.AutomaticRefreshCount);
    }

    [Fact]
    public void MarkRefreshAttempt_ShouldBeThreadSafe()
    {
        var diagnostics = new UAuthClientDiagnostics();

        const int attemptsPerTrigger = 1000;

        var triggers = Enum.GetValues<UAuthRefreshTrigger>();

        Parallel.For(
            0,
            attemptsPerTrigger * triggers.Length,
            i =>
            {
                var trigger = triggers[i % triggers.Length];

                diagnostics.MarkRefreshAttempt(trigger);
            });

        Assert.Equal(
            attemptsPerTrigger,
            diagnostics.ManualRefreshCount);

        Assert.Equal(
            attemptsPerTrigger,
            diagnostics.BackgroundRefreshCount);

        Assert.Equal(
            attemptsPerTrigger,
            diagnostics.ProactiveRefreshCount);

        Assert.Equal(
            attemptsPerTrigger,
            diagnostics.ReactiveRefreshCount);

        Assert.Equal(
            attemptsPerTrigger,
            diagnostics.RecoveryRefreshCount);

        Assert.Equal(
            attemptsPerTrigger * 3,
            diagnostics.AutomaticRefreshCount);

        Assert.Equal(
            attemptsPerTrigger * 5,
            diagnostics.RefreshAttemptCount);
    }

    // --------------------------------------------------------
    // Refresh outcomes
    // --------------------------------------------------------

    [Fact]
    public void MarkRefreshOutcomes_ShouldIncrementCorrectCounters()
    {
        var diagnostics = new UAuthClientDiagnostics();

        diagnostics.MarkRefreshTouched();
        diagnostics.MarkRefreshRotated();
        diagnostics.MarkRefreshNoOp();
        diagnostics.MarkRefreshReauthRequired();
        diagnostics.MarkRefreshSuccess();

        Assert.Equal(1, diagnostics.RefreshTouchedCount);
        Assert.Equal(1, diagnostics.RefreshRotatedCount);
        Assert.Equal(1, diagnostics.RefreshNoOpCount);
        Assert.Equal(1, diagnostics.RefreshReauthRequiredCount);
        Assert.Equal(1, diagnostics.RefreshSuccessCount);
    }

    [Fact]
    public void MarkRefreshOutcome_ShouldNotIncrementAttemptCounters()
    {
        var diagnostics = new UAuthClientDiagnostics();

        diagnostics.MarkRefreshTouched();
        diagnostics.MarkRefreshRotated();
        diagnostics.MarkRefreshNoOp();
        diagnostics.MarkRefreshReauthRequired();
        diagnostics.MarkRefreshSuccess();

        Assert.Equal(0, diagnostics.RefreshAttemptCount);
        Assert.Equal(0, diagnostics.AutomaticRefreshCount);
        Assert.Equal(0, diagnostics.ManualRefreshCount);
    }

    [Fact]
    public void MarkRefreshAttempt_ShouldNotIncrementOutcomeCounters()
    {
        var diagnostics = new UAuthClientDiagnostics();

        diagnostics.MarkRefreshAttempt(
            UAuthRefreshTrigger.Proactive);

        Assert.Equal(1, diagnostics.RefreshAttemptCount);

        Assert.Equal(0, diagnostics.RefreshTouchedCount);
        Assert.Equal(0, diagnostics.RefreshRotatedCount);
        Assert.Equal(0, diagnostics.RefreshNoOpCount);
        Assert.Equal(0, diagnostics.RefreshReauthRequiredCount);
        Assert.Equal(0, diagnostics.RefreshSuccessCount);
    }

    [Fact]
    public void MarkRefreshReauthRequired_ShouldNotTerminateBackgroundCoordinator()
    {
        var diagnostics = new UAuthClientDiagnostics();

        diagnostics.MarkStarted();
        diagnostics.MarkRefreshReauthRequired();

        Assert.Equal(1, diagnostics.RefreshReauthRequiredCount);

        Assert.True(diagnostics.IsRunning);
        Assert.False(diagnostics.IsTerminated);
        Assert.Equal(0, diagnostics.TerminatedCount);
    }

    // --------------------------------------------------------
    // Changed event
    // --------------------------------------------------------

    [Theory]
    [InlineData(UAuthRefreshTrigger.Manual)]
    [InlineData(UAuthRefreshTrigger.Background)]
    [InlineData(UAuthRefreshTrigger.Proactive)]
    [InlineData(UAuthRefreshTrigger.Reactive)]
    [InlineData(UAuthRefreshTrigger.Recovery)]
    public void MarkRefreshAttempt_ShouldRaiseChangedOnce(
        UAuthRefreshTrigger trigger)
    {
        var diagnostics = new UAuthClientDiagnostics();

        var changeCount = 0;

        diagnostics.Changed += () => changeCount++;

        diagnostics.MarkRefreshAttempt(trigger);

        Assert.Equal(1, changeCount);
    }

    [Fact]
    public void ChangedEvent_ShouldFire_OnLifecycleAndOutcomeChanges()
    {
        var diagnostics = new UAuthClientDiagnostics();

        var changeCount = 0;

        diagnostics.Changed += () => changeCount++;

        diagnostics.MarkStarted();
        Assert.Equal(1, changeCount);

        diagnostics.MarkRefreshTouched();
        Assert.Equal(2, changeCount);

        diagnostics.MarkRefreshRotated();
        Assert.Equal(3, changeCount);

        diagnostics.MarkRefreshNoOp();
        Assert.Equal(4, changeCount);

        diagnostics.MarkRefreshSuccess();
        Assert.Equal(5, changeCount);

        diagnostics.MarkRefreshReauthRequired();
        Assert.Equal(6, changeCount);

        diagnostics.MarkTerminated(
            CoordinatorTerminationReason.ReauthRequired);

        Assert.Equal(7, changeCount);

        diagnostics.MarkStopped();
        Assert.Equal(8, changeCount);
    }

    [Fact]
    public void InvalidRefreshTrigger_ShouldNotRaiseChanged()
    {
        var diagnostics = new UAuthClientDiagnostics();

        var changeCount = 0;

        diagnostics.Changed += () => changeCount++;

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            diagnostics.MarkRefreshAttempt(
                (UAuthRefreshTrigger)999));

        Assert.Equal(0, changeCount);
    }

    // --------------------------------------------------------
    // Background scheduling
    // --------------------------------------------------------

    [Fact]
    public void SetNextAutomaticRefresh_ShouldStoreScheduledTime()
    {
        var diagnostics = new UAuthClientDiagnostics();

        var scheduledAt = DateTimeOffset.UtcNow.AddMinutes(5);

        diagnostics.SetNextAutomaticRefresh(scheduledAt);

        Assert.Equal(
            scheduledAt,
            diagnostics.NextAutomaticRefreshAt);
    }

    [Fact]
    public void SetNextAutomaticRefresh_ShouldNotifyOnlyWhenChanged()
    {
        var diagnostics = new UAuthClientDiagnostics();

        var changeCount = 0;

        diagnostics.Changed += () => changeCount++;

        var scheduledAt = DateTimeOffset.UtcNow.AddMinutes(5);

        diagnostics.SetNextAutomaticRefresh(scheduledAt);
        Assert.Equal(1, changeCount);

        diagnostics.SetNextAutomaticRefresh(scheduledAt);
        Assert.Equal(1, changeCount);

        diagnostics.SetNextAutomaticRefresh(
            scheduledAt.AddMinutes(1));

        Assert.Equal(2, changeCount);

        diagnostics.SetNextAutomaticRefresh(null);
        Assert.Equal(3, changeCount);

        diagnostics.SetNextAutomaticRefresh(null);
        Assert.Equal(3, changeCount);
    }

    [Fact]
    public void SetNextAutomaticRefresh_ShouldNotIncrementAttempts()
    {
        var diagnostics = new UAuthClientDiagnostics();

        diagnostics.SetNextAutomaticRefresh(
            DateTimeOffset.UtcNow.AddMinutes(5));

        Assert.Equal(0, diagnostics.RefreshAttemptCount);
        Assert.Equal(0, diagnostics.BackgroundRefreshCount);
    }

    // --------------------------------------------------------
    // Refresh eligibility
    // --------------------------------------------------------

    [Fact]
    public void AnonymousClient_ShouldNotHaveRefreshEligibility()
    {
        var fixture = new DiagnosticsFixture();

        Assert.Null(fixture.Diagnostics.NextRefreshEligibleAt);
        Assert.Null(fixture.Diagnostics.NextAutomaticRefreshAt);
    }

    [Fact]
    public void CookieAuthentication_ShouldExposeIntervalBasedEligibility()
    {
        var fixture = new DiagnosticsFixture();

        fixture.AuthenticateCookie();

        Assert.Equal(
            fixture.Clock.UtcNow.AddMinutes(5),
            fixture.Diagnostics.NextRefreshEligibleAt);
    }

    [Fact]
    public void OpaqueAuthentication_ShouldExposeIntervalBasedEligibility()
    {
        var fixture = new DiagnosticsFixture();

        fixture.AuthenticateToken(
            "opaque-token",
            TimeSpan.FromHours(1),
            TokenFormat.Opaque);

        Assert.Equal(
            fixture.Clock.UtcNow.AddMinutes(5),
            fixture.Diagnostics.NextRefreshEligibleAt);
    }

    [Fact]
    public void JwtAuthentication_ShouldExposeExpirationBasedEligibility()
    {
        var fixture = new DiagnosticsFixture();

        fixture.AuthenticateToken(
            "jwt-token",
            TimeSpan.FromMinutes(10));

        Assert.Equal(
            fixture.Clock.UtcNow.AddMinutes(9),
            fixture.Diagnostics.NextRefreshEligibleAt);
    }

    [Fact]
    public void ProactiveOnly_ShouldExposeEligibilityWithoutBackgroundSchedule()
    {
        var fixture = new DiagnosticsFixture(
            background: false);

        fixture.AuthenticateCookie();

        Assert.NotNull(
            fixture.Diagnostics.NextRefreshEligibleAt);

        Assert.Null(
            fixture.Diagnostics.NextAutomaticRefreshAt);

        Assert.False(fixture.Diagnostics.IsRunning);

        Assert.Equal(
            0,
            fixture.Diagnostics.BackgroundRefreshCount);
    }

    [Fact]
    public void Eligibility_ShouldRemainDueUntilRefreshed()
    {
        var fixture = new DiagnosticsFixture();

        fixture.AuthenticateCookie();

        var original =
            fixture.Diagnostics.NextRefreshEligibleAt;

        fixture.Clock.Advance(TimeSpan.FromMinutes(10));

        Assert.Equal(
            original,
            fixture.Diagnostics.NextRefreshEligibleAt);

        Assert.True(
            fixture.Schedule.IsDue(fixture.Store.Capture()));

        Assert.Equal(
            0,
            fixture.Diagnostics.RefreshAttemptCount);
    }

    [Fact]
    public void SuccessfulCookieRefresh_ShouldUpdateEligibility()
    {
        var fixture = new DiagnosticsFixture();

        fixture.AuthenticateCookie();

        fixture.Clock.Advance(TimeSpan.FromMinutes(5));

        fixture.Schedule.MarkRefreshed(
            fixture.Store.Capture());

        Assert.Equal(
            fixture.Clock.UtcNow.AddMinutes(5),
            fixture.Diagnostics.NextRefreshEligibleAt);
    }

    [Fact]
    public void JwtRotation_ShouldUpdateEligibility()
    {
        var fixture = new DiagnosticsFixture();

        fixture.AuthenticateToken(
            "original-token",
            TimeSpan.FromMinutes(10));

        fixture.Clock.Advance(TimeSpan.FromMinutes(9));

        var expected = fixture.Store.Capture();

        Assert.True(
            fixture.Store.TryRotate(
                expected,
                fixture.CreateToken(
                    "rotated-token",
                    TimeSpan.FromMinutes(10))));

        fixture.Schedule.MarkRefreshed(expected);

        Assert.Equal(
            fixture.Clock.UtcNow.AddMinutes(9),
            fixture.Diagnostics.NextRefreshEligibleAt);
    }

    [Fact]
    public void BackgroundSchedule_ShouldBeIndependentOfEligibility()
    {
        var fixture = new DiagnosticsFixture(
            background: true);

        fixture.AuthenticateCookie();

        var eligibility =
            fixture.Diagnostics.NextRefreshEligibleAt;

        var scheduledAt =
            fixture.Clock.UtcNow.AddMinutes(7);

        fixture.Diagnostics.SetNextAutomaticRefresh(
            scheduledAt);

        Assert.Equal(
            eligibility,
            fixture.Diagnostics.NextRefreshEligibleAt);

        Assert.Equal(
            scheduledAt,
            fixture.Diagnostics.NextAutomaticRefreshAt);

        fixture.Diagnostics.SetNextAutomaticRefresh(null);

        Assert.Null(
            fixture.Diagnostics.NextAutomaticRefreshAt);

        Assert.Equal(
            eligibility,
            fixture.Diagnostics.NextRefreshEligibleAt);
    }

    [Fact]
    public void StoppingBackground_ShouldNotClearProactiveEligibility()
    {
        var fixture = new DiagnosticsFixture(
            background: true);

        fixture.AuthenticateCookie();

        fixture.Diagnostics.MarkStarted();

        fixture.Diagnostics.SetNextAutomaticRefresh(
            fixture.Clock.UtcNow.AddMinutes(5));

        var eligibility =
            fixture.Diagnostics.NextRefreshEligibleAt;

        fixture.Diagnostics.MarkStopped();

        Assert.Null(
            fixture.Diagnostics.NextAutomaticRefreshAt);

        Assert.Equal(
            eligibility,
            fixture.Diagnostics.NextRefreshEligibleAt);
    }

    // --------------------------------------------------------
    // Read-only diagnostics
    // --------------------------------------------------------

    [Fact]
    public void ReadingEligibility_ShouldNotPostponeSchedule()
    {
        var fixture = new DiagnosticsFixture();

        fixture.AuthenticateToken(
            "jwt-token",
            TimeSpan.FromMinutes(10));

        var original =
            fixture.Diagnostics.NextRefreshEligibleAt;

        for (var i = 0; i < 5; i++)
        {
            fixture.Clock.Advance(
                TimeSpan.FromMinutes(1));

            Assert.Equal(
                original,
                fixture.Diagnostics.NextRefreshEligibleAt);
        }

        Assert.Equal(
            0,
            fixture.Diagnostics.RefreshAttemptCount);
    }

    [Fact]
    public void ReadingEligibility_ShouldNotInitializeJwtSchedule()
    {
        var fixture = new DiagnosticsFixture();

        fixture.Store.Replace(
            fixture.CreateToken(
                "unscheduled-token",
                TimeSpan.FromSeconds(30)));

        // No schedule initialization has occurred yet.
        Assert.Null(
            fixture.Diagnostics.NextRefreshEligibleAt);

        fixture.Clock.Advance(TimeSpan.FromSeconds(10));

        Assert.Null(
            fixture.Diagnostics.NextRefreshEligibleAt);

        // Explicit authentication initializes the schedule.
        fixture.Schedule.MarkAuthenticated(
            fixture.Store.Capture());

        // Remaining lifetime is 20 seconds.
        // The threshold is clamped to half that lifetime.
        Assert.Equal(
            fixture.Clock.UtcNow.AddSeconds(10),
            fixture.Diagnostics.NextRefreshEligibleAt);
    }

    [Fact]
    public void ReadingEligibility_ShouldNotRaiseChanged()
    {
        var fixture = new DiagnosticsFixture();

        fixture.AuthenticateCookie();

        var changeCount = 0;

        fixture.Diagnostics.Changed += () => changeCount++;

        _ = fixture.Diagnostics.NextRefreshEligibleAt;

        fixture.Clock.Advance(TimeSpan.FromMinutes(5));

        _ = fixture.Diagnostics.NextRefreshEligibleAt;

        Assert.Equal(0, changeCount);
    }

    // --------------------------------------------------------
    // Authentication lifecycle isolation
    // --------------------------------------------------------

    [Fact]
    public void Logout_ShouldClearCookieEligibility()
    {
        var fixture = new DiagnosticsFixture();

        fixture.AuthenticateCookie();

        Assert.NotNull(
            fixture.Diagnostics.NextRefreshEligibleAt);

        var expected = fixture.Store.Capture();

        fixture.Store.Clear();

        fixture.Schedule.MarkUnauthenticated(
            expected.Epoch);

        Assert.Null(
            fixture.Diagnostics.NextRefreshEligibleAt);
    }

    [Fact]
    public void Logout_ShouldClearJwtEligibility()
    {
        var fixture = new DiagnosticsFixture();

        fixture.AuthenticateToken(
            "jwt-token",
            TimeSpan.FromMinutes(10));

        Assert.NotNull(
            fixture.Diagnostics.NextRefreshEligibleAt);

        var expected = fixture.Store.Capture();

        fixture.Store.Clear();

        fixture.Schedule.MarkUnauthenticated(
            expected.Epoch);

        Assert.Null(
            fixture.Diagnostics.NextRefreshEligibleAt);
    }

    [Fact]
    public void ChangedAuthenticationEpoch_ShouldHideStaleEligibility()
    {
        var fixture = new DiagnosticsFixture();

        fixture.AuthenticateCookie();

        Assert.NotNull(
            fixture.Diagnostics.NextRefreshEligibleAt);

        // The token store changes before schedule cleanup.
        fixture.Store.Clear();

        Assert.Null(
            fixture.Diagnostics.NextRefreshEligibleAt);
    }

    [Fact]
    public void AccountSwitch_ShouldNotExposePreviousJwtSchedule()
    {
        var fixture = new DiagnosticsFixture();

        fixture.AuthenticateToken(
            "first-user-token",
            TimeSpan.FromMinutes(10));

        fixture.Clock.Advance(TimeSpan.FromMinutes(2));

        fixture.Store.Replace(
            fixture.CreateToken(
                "second-user-token",
                TimeSpan.FromMinutes(30)));

        Assert.Null(
            fixture.Diagnostics.NextRefreshEligibleAt);

        fixture.Schedule.MarkAuthenticated(
            fixture.Store.Capture());

        Assert.Equal(
            fixture.Clock.UtcNow.AddMinutes(29),
            fixture.Diagnostics.NextRefreshEligibleAt);
    }

    [Fact]
    public void StaleRefreshCompletion_ShouldNotChangeNewAccountEligibility()
    {
        var fixture = new DiagnosticsFixture();

        fixture.AuthenticateCookie();

        var previous = fixture.Store.Capture();

        fixture.Clock.Advance(TimeSpan.FromMinutes(2));

        fixture.AuthenticateCookie();

        var currentEligibility =
            fixture.Diagnostics.NextRefreshEligibleAt;

        fixture.Clock.Advance(TimeSpan.FromMinutes(1));

        fixture.Schedule.MarkRefreshed(previous);

        Assert.Equal(
            currentEligibility,
            fixture.Diagnostics.NextRefreshEligibleAt);
    }

    [Fact]
    public void IndependentDiagnosticsInstances_ShouldNotShareState()
    {
        var first = new DiagnosticsFixture();
        var second = new DiagnosticsFixture();

        first.AuthenticateCookie();

        first.Diagnostics.MarkRefreshAttempt(
            UAuthRefreshTrigger.Proactive);

        first.Diagnostics.MarkRefreshTouched();

        Assert.Equal(
            1,
            first.Diagnostics.RefreshAttemptCount);

        Assert.NotNull(
            first.Diagnostics.NextRefreshEligibleAt);

        Assert.Equal(
            0,
            second.Diagnostics.RefreshAttemptCount);

        Assert.Equal(
            0,
            second.Diagnostics.RefreshTouchedCount);

        Assert.Null(
            second.Diagnostics.NextRefreshEligibleAt);
    }

    // --------------------------------------------------------
    // Fixture
    // --------------------------------------------------------

    private sealed class DiagnosticsFixture
    {
        public TestClock Clock { get; } = new(
            new DateTimeOffset(
                2026, 1, 1, 12, 0, 0, TimeSpan.Zero));

        public InMemoryUAuthTokenStore Store { get; } = new();

        public UAuthRefreshSchedule Schedule { get; }

        public UAuthClientDiagnostics Diagnostics { get; }

        public DiagnosticsFixture(bool background = false)
        {
            var options = Options.Create(
                new UAuthClientOptions
                {
                    AutoRefresh = new()
                    {
                        Background = background,
                        Proactive = true,
                        Reactive = true,
                        Interval = TimeSpan.FromMinutes(5),
                        RefreshBeforeExpiration =
                            TimeSpan.FromMinutes(1)
                    }
                });

            Schedule = new UAuthRefreshSchedule(
                Store,
                options,
                Clock);

            Diagnostics = new UAuthClientDiagnostics(
                Schedule);
        }

        public void AuthenticateCookie()
        {
            Store.Clear();

            Schedule.MarkAuthenticated(
                Store.Capture());
        }

        public void AuthenticateToken(
            string value,
            TimeSpan lifetime,
            TokenFormat format = TokenFormat.Jwt)
        {
            Store.Replace(
                CreateToken(value, lifetime, format));

            Schedule.MarkAuthenticated(
                Store.Capture());
        }

        public AccessToken CreateToken(
            string value,
            TimeSpan lifetime,
            TokenFormat format = TokenFormat.Jwt)
        {
            return new AccessToken
            {
                Token = value,
                Format = format,
                ExpiresAt = Clock.UtcNow + lifetime
            };
        }
    }
}
