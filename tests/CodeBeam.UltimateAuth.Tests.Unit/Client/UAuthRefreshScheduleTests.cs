using AwesomeAssertions;
using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Tests.Unit.Client;

public sealed class UAuthRefreshScheduleTests
{
    private readonly TestClock _clock = new(new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero));

    private readonly InMemoryUAuthTokenStore _store = new();

    private readonly UAuthClientAutoRefreshOptions _options = new()
    {
        Interval = TimeSpan.FromMinutes(5),
        RefreshBeforeExpiration = TimeSpan.FromMinutes(1)
    };

    private UAuthRefreshSchedule CreateSut()
    {
        return new UAuthRefreshSchedule(
            _store,
            Options.Create(new UAuthClientOptions
            {
                AutoRefresh = _options
            }),
            _clock);
    }

    private AccessToken Token(
        string value,
        TimeSpan lifetime,
        TokenFormat format = TokenFormat.Jwt)
    {
        return new AccessToken
        {
            Token = value,
            Format = format,
            ExpiresAt = _clock.UtcNow + lifetime
        };
    }

    private UAuthTokenSnapshot AuthenticateJwt(
        UAuthRefreshSchedule sut,
        TimeSpan lifetime)
    {
        _store.Replace(Token("jwt-token", lifetime));

        var snapshot = _store.Capture();

        sut.MarkAuthenticated(snapshot);

        return snapshot;
    }

    private UAuthTokenSnapshot AuthenticateCookie(
        UAuthRefreshSchedule sut)
    {
        var snapshot = _store.Capture();

        sut.MarkAuthenticated(snapshot);

        return snapshot;
    }

    // --------------------------------------------------------
    // Default configuration
    // --------------------------------------------------------

    [Fact]
    public void Interval_Should_Default_To_Five_Minutes()
    {
        _options.Interval = null;

        var sut = CreateSut();

        sut.Interval.Should().Be(
            TimeSpan.FromMinutes(5));
    }

    [Theory]
    [InlineData(10)]
    [InlineData(60)]
    [InlineData(300)]
    [InlineData(900)]
    public void Interval_Should_Use_Configured_Value(
        int seconds)
    {
        _options.Interval = TimeSpan.FromSeconds(seconds);

        var sut = CreateSut();

        sut.Interval.Should().Be(
            TimeSpan.FromSeconds(seconds));
    }

    // --------------------------------------------------------
    // Anonymous and cookie-only authentication
    // --------------------------------------------------------

    [Fact]
    public void Anonymous_Should_Not_Have_Refresh_Schedule()
    {
        var sut = CreateSut();

        var snapshot = _store.Capture();

        sut.IsAuthenticated(snapshot).Should().BeFalse();
        sut.GetNextRefreshAt(snapshot).Should().BeNull();
        sut.IsDue(snapshot).Should().BeFalse();

        _clock.Advance(TimeSpan.FromDays(1));

        sut.IsDue(snapshot).Should().BeFalse();
    }

    [Fact]
    public void Cookie_Session_Should_Become_Due_At_Interval()
    {
        var sut = CreateSut();

        var authenticatedAt = _clock.UtcNow;

        var snapshot = AuthenticateCookie(sut);

        sut.IsAuthenticated(snapshot).Should().BeTrue();

        sut.GetNextRefreshAt(snapshot).Should().Be(
            authenticatedAt.AddMinutes(5));

        sut.IsDue(snapshot).Should().BeFalse();

        _clock.Advance(
            TimeSpan.FromMinutes(5) -
            TimeSpan.FromTicks(1));

        sut.IsDue(snapshot).Should().BeFalse();

        _clock.Advance(TimeSpan.FromTicks(1));

        sut.IsDue(snapshot).Should().BeTrue();
    }

    [Fact]
    public void Cookie_Session_Should_Remain_Due_Until_Refreshed()
    {
        var sut = CreateSut();

        var snapshot = AuthenticateCookie(sut);

        var next = sut.GetNextRefreshAt(snapshot);

        _clock.Advance(TimeSpan.FromMinutes(5));

        sut.IsDue(snapshot).Should().BeTrue();

        _clock.Advance(TimeSpan.FromHours(1));

        sut.IsDue(snapshot).Should().BeTrue();

        sut.GetNextRefreshAt(snapshot).Should().Be(next);
    }

    [Fact]
    public void Successful_Cookie_Refresh_Should_Reset_Interval()
    {
        var sut = CreateSut();

        var snapshot = AuthenticateCookie(sut);

        _clock.Advance(TimeSpan.FromMinutes(7));

        sut.IsDue(snapshot).Should().BeTrue();

        var refreshedAt = _clock.UtcNow;

        sut.MarkRefreshed(snapshot);

        sut.GetNextRefreshAt(snapshot).Should().Be(
            refreshedAt.AddMinutes(5));

        sut.IsDue(snapshot).Should().BeFalse();

        _clock.Advance(TimeSpan.FromMinutes(5));

        sut.IsDue(snapshot).Should().BeTrue();
    }

    [Fact]
    public void Repeated_Validation_Should_Not_Postpone_Refresh()
    {
        var sut = CreateSut();

        var snapshot = AuthenticateCookie(sut);

        var originalNext = sut.GetNextRefreshAt(snapshot);

        for (var i = 0; i < 4; i++)
        {
            _clock.Advance(TimeSpan.FromMinutes(1));

            sut.MarkAuthenticated(snapshot);

            sut.GetNextRefreshAt(snapshot)
                .Should().Be(originalNext);
        }

        sut.IsDue(snapshot).Should().BeFalse();

        _clock.Advance(TimeSpan.FromMinutes(1));

        sut.MarkAuthenticated(snapshot);

        sut.IsDue(snapshot).Should().BeTrue();
    }

    // --------------------------------------------------------
    // Opaque token scheduling
    // --------------------------------------------------------

    [Theory]
    [InlineData(30)]
    [InlineData(300)]
    [InlineData(3600)]
    public void Opaque_Should_Use_Interval_Not_Token_Expiration(
        int lifetimeSeconds)
    {
        var sut = CreateSut();

        var authenticatedAt = _clock.UtcNow;

        _store.Replace(Token(
            "opaque-token",
            TimeSpan.FromSeconds(lifetimeSeconds),
            TokenFormat.Opaque));

        var snapshot = _store.Capture();

        sut.MarkAuthenticated(snapshot);

        sut.GetNextRefreshAt(snapshot).Should().Be(
            authenticatedAt.AddMinutes(5));

        sut.IsDue(snapshot).Should().BeFalse();

        _clock.Advance(TimeSpan.FromMinutes(5));

        sut.IsDue(snapshot).Should().BeTrue();
    }

    [Fact]
    public void Opaque_Without_Authentication_Should_Not_Be_Scheduled()
    {
        var sut = CreateSut();

        _store.Replace(Token(
            "opaque-token",
            TimeSpan.FromMinutes(10),
            TokenFormat.Opaque));

        var snapshot = _store.Capture();

        sut.IsAuthenticated(snapshot).Should().BeFalse();
        sut.GetNextRefreshAt(snapshot).Should().BeNull();
        sut.IsDue(snapshot).Should().BeFalse();
    }

    // --------------------------------------------------------
    // JWT expiration scheduling
    // --------------------------------------------------------

    [Fact]
    public void Jwt_Should_Become_Due_Exactly_At_Threshold()
    {
        var sut = CreateSut();

        var authenticatedAt = _clock.UtcNow;

        var snapshot = AuthenticateJwt(
            sut,
            TimeSpan.FromMinutes(10));

        sut.GetNextRefreshAt(snapshot).Should().Be(
            authenticatedAt.AddMinutes(9));

        _clock.Advance(
            TimeSpan.FromMinutes(9) -
            TimeSpan.FromTicks(1));

        sut.IsDue(snapshot).Should().BeFalse();

        _clock.Advance(TimeSpan.FromTicks(1));

        sut.IsDue(snapshot).Should().BeTrue();
    }

    [Theory]
    [InlineData(539, false)]
    [InlineData(540, true)]
    [InlineData(599, true)]
    [InlineData(600, true)]
    [InlineData(601, true)]
    public void Jwt_Should_Respect_Expiration_Threshold(
        int elapsedSeconds,
        bool expectedDue)
    {
        var sut = CreateSut();

        var snapshot = AuthenticateJwt(
            sut,
            TimeSpan.FromMinutes(10));

        _clock.Advance(
            TimeSpan.FromSeconds(elapsedSeconds));

        sut.IsDue(snapshot).Should().Be(expectedDue);
    }

    [Fact]
    public void Jwt_With_Zero_Threshold_Should_Refresh_At_Expiration()
    {
        _options.RefreshBeforeExpiration = TimeSpan.Zero;

        var sut = CreateSut();

        var snapshot = AuthenticateJwt(
            sut,
            TimeSpan.FromMinutes(10));

        sut.GetNextRefreshAt(snapshot).Should().Be(
            snapshot.Token!.ExpiresAt);

        _clock.Advance(
            TimeSpan.FromMinutes(10) -
            TimeSpan.FromTicks(1));

        sut.IsDue(snapshot).Should().BeFalse();

        _clock.Advance(TimeSpan.FromTicks(1));

        sut.IsDue(snapshot).Should().BeTrue();
    }

    [Theory]
    [InlineData(1)]
    [InlineData(5)]
    [InlineData(60)]
    [InlineData(3600)]
    public void Jwt_Should_Not_Use_Opaque_Refresh_Interval(
        int intervalSeconds)
    {
        _options.Interval =
            TimeSpan.FromSeconds(intervalSeconds);

        var sut = CreateSut();

        var authenticatedAt = _clock.UtcNow;

        var snapshot = AuthenticateJwt(
            sut,
            TimeSpan.FromMinutes(10));

        sut.GetNextRefreshAt(snapshot).Should().Be(
            authenticatedAt.AddMinutes(9));
    }

    // --------------------------------------------------------
    // Short-lived JWT protection
    // --------------------------------------------------------

    [Theory]
    [InlineData(10, 60, 5)]
    [InlineData(30, 60, 15)]
    [InlineData(60, 60, 30)]
    [InlineData(60, 120, 30)]
    [InlineData(120, 60, 60)]
    [InlineData(120, 30, 90)]
    [InlineData(600, 60, 540)]
    public void Jwt_Threshold_Should_Be_Clamped_When_Necessary(
        int lifetimeSeconds,
        int thresholdSeconds,
        int expectedRefreshAfterSeconds)
    {
        _options.RefreshBeforeExpiration =
            TimeSpan.FromSeconds(thresholdSeconds);

        var sut = CreateSut();

        var authenticatedAt = _clock.UtcNow;

        var snapshot = AuthenticateJwt(
            sut,
            TimeSpan.FromSeconds(lifetimeSeconds));

        sut.GetNextRefreshAt(snapshot).Should().Be(
            authenticatedAt.AddSeconds(
                expectedRefreshAfterSeconds));

        sut.IsDue(snapshot).Should().BeFalse();

        _clock.Advance(
            TimeSpan.FromSeconds(
                expectedRefreshAfterSeconds) -
            TimeSpan.FromTicks(1));

        sut.IsDue(snapshot).Should().BeFalse();

        _clock.Advance(TimeSpan.FromTicks(1));

        sut.IsDue(snapshot).Should().BeTrue();
    }

    [Fact]
    public void Short_Lived_Jwt_Should_Not_Immediately_Refresh_After_Rotation()
    {
        var sut = CreateSut();

        var original = AuthenticateJwt(
            sut,
            TimeSpan.FromSeconds(30));

        _clock.Advance(TimeSpan.FromSeconds(15));

        sut.IsDue(original).Should().BeTrue();

        var refreshedAt = _clock.UtcNow;

        _store.TryRotate(
            original,
            Token(
                "rotated-token",
                TimeSpan.FromSeconds(30)))
            .Should().BeTrue();

        sut.MarkRefreshed(original);

        var rotated = _store.Capture();

        sut.GetNextRefreshAt(rotated).Should().Be(
            refreshedAt.AddSeconds(15));

        sut.IsDue(rotated).Should().BeFalse();

        _clock.Advance(TimeSpan.FromSeconds(14));

        sut.IsDue(rotated).Should().BeFalse();

        _clock.Advance(TimeSpan.FromSeconds(1));

        sut.IsDue(rotated).Should().BeTrue();
    }

    [Fact]
    public void Repeated_Short_Lived_Rotations_Should_Not_Create_Refresh_Storm()
    {
        var sut = CreateSut();

        var current = AuthenticateJwt(
            sut,
            TimeSpan.FromSeconds(30));

        var initialEpoch = current.Epoch;
        var initialGeneration = current.Generation;

        for (var i = 0; i < 20; i++)
        {
            sut.IsDue(current).Should().BeFalse();

            _clock.Advance(TimeSpan.FromSeconds(15));

            sut.IsDue(current).Should().BeTrue();

            _store.TryRotate(
                current,
                Token(
                    $"rotated-token-{i}",
                    TimeSpan.FromSeconds(30)))
                .Should().BeTrue();

            sut.MarkRefreshed(current);

            current = _store.Capture();

            sut.IsDue(current).Should().BeFalse();

            sut.GetNextRefreshAt(current).Should().Be(
                _clock.UtcNow.AddSeconds(15));
        }

        current.Epoch.Should().Be(initialEpoch);

        current.Generation.Should().Be(
            initialGeneration + 20);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(-60)]
    public void Already_Expired_Jwt_Should_Be_Due_Immediately(
        int lifetimeSeconds)
    {
        var sut = CreateSut();

        var snapshot = AuthenticateJwt(
            sut,
            TimeSpan.FromSeconds(lifetimeSeconds));

        sut.IsDue(snapshot).Should().BeTrue();

        sut.GetNextRefreshAt(snapshot).Should().Be(
            snapshot.Token!.ExpiresAt);
    }

    // --------------------------------------------------------
    // Successful refresh and rotation
    // --------------------------------------------------------

    [Fact]
    public void Jwt_Rotation_Should_Recalculate_Next_Refresh()
    {
        var sut = CreateSut();

        var original = AuthenticateJwt(
            sut,
            TimeSpan.FromMinutes(10));

        _clock.Advance(TimeSpan.FromMinutes(9));

        sut.IsDue(original).Should().BeTrue();

        var refreshedAt = _clock.UtcNow;

        _store.TryRotate(
            original,
            Token(
                "rotated-token",
                TimeSpan.FromMinutes(20)))
            .Should().BeTrue();

        sut.MarkRefreshed(original);

        var rotated = _store.Capture();

        sut.GetNextRefreshAt(rotated).Should().Be(
            refreshedAt.AddMinutes(19));

        sut.IsDue(rotated).Should().BeFalse();

        sut.IsAuthenticated(rotated).Should().BeTrue();
    }

    [Fact]
    public void Refresh_Without_Token_Rotation_Should_Not_Extend_Jwt_Expiration()
    {
        var sut = CreateSut();

        var snapshot = AuthenticateJwt(
            sut,
            TimeSpan.FromMinutes(10));

        _clock.Advance(TimeSpan.FromMinutes(9));

        sut.IsDue(snapshot).Should().BeTrue();

        sut.MarkRefreshed(snapshot);

        _clock.Advance(TimeSpan.FromMinutes(1));

        sut.IsDue(snapshot).Should().BeTrue();

        _store.Capture().Should().Be(snapshot);

        _store.Read()!.ExpiresAt.Should().Be(
            _clock.UtcNow);
    }

    // --------------------------------------------------------
    // Authentication lifecycle
    // --------------------------------------------------------

    [Fact]
    public void Logout_Should_Remove_Cookie_Refresh_Schedule()
    {
        var sut = CreateSut();

        var original = AuthenticateCookie(sut);

        _store.Clear();

        sut.MarkUnauthenticated(original.Epoch);

        var current = _store.Capture();

        sut.IsAuthenticated(current).Should().BeFalse();
        sut.GetNextRefreshAt(current).Should().BeNull();
        sut.IsDue(current).Should().BeFalse();

        _clock.Advance(TimeSpan.FromHours(1));

        sut.IsDue(current).Should().BeFalse();
    }

    [Fact]
    public void Logout_Should_Remove_Jwt_Refresh_Schedule()
    {
        var sut = CreateSut();

        var original = AuthenticateJwt(
            sut,
            TimeSpan.FromMinutes(10));

        _store.Clear();

        sut.MarkUnauthenticated(original.Epoch);

        var current = _store.Capture();

        sut.IsAuthenticated(current).Should().BeFalse();
        sut.GetNextRefreshAt(current).Should().BeNull();
        sut.IsDue(current).Should().BeFalse();
    }

    [Fact]
    public void Unconditional_Clear_Should_Reset_Schedule()
    {
        var sut = CreateSut();

        var snapshot = AuthenticateCookie(sut);

        sut.MarkUnauthenticated();

        sut.IsAuthenticated(snapshot).Should().BeFalse();
        sut.GetNextRefreshAt(snapshot).Should().BeNull();
        sut.IsDue(snapshot).Should().BeFalse();
    }

    [Fact]
    public void New_Authentication_Should_Start_New_Interval()
    {
        var sut = CreateSut();

        var original = AuthenticateCookie(sut);

        _clock.Advance(TimeSpan.FromMinutes(4));

        _store.Clear();

        var current = _store.Capture();

        sut.MarkAuthenticated(current);

        current.Epoch.Should().NotBe(original.Epoch);

        sut.GetNextRefreshAt(current).Should().Be(
            _clock.UtcNow.AddMinutes(5));

        _clock.Advance(TimeSpan.FromMinutes(1));

        sut.IsDue(current).Should().BeFalse();

        _clock.Advance(TimeSpan.FromMinutes(4));

        sut.IsDue(current).Should().BeTrue();
    }

    [Fact]
    public void Stale_Authentication_Event_Should_Not_Restore_Old_Schedule()
    {
        var sut = CreateSut();

        var original = AuthenticateCookie(sut);

        _store.Clear();

        sut.MarkUnauthenticated(original.Epoch);

        sut.MarkAuthenticated(original);

        var current = _store.Capture();

        sut.IsAuthenticated(original).Should().BeFalse();
        sut.IsAuthenticated(current).Should().BeFalse();
        sut.GetNextRefreshAt(current).Should().BeNull();
    }

    [Fact]
    public void Stale_Logout_Should_Not_Clear_New_Authentication_Schedule()
    {
        var sut = CreateSut();

        var original = AuthenticateCookie(sut);

        _store.Clear();

        var current = _store.Capture();

        sut.MarkAuthenticated(current);

        var next = sut.GetNextRefreshAt(current);

        sut.MarkUnauthenticated(original.Epoch);

        sut.IsAuthenticated(current).Should().BeTrue();

        sut.GetNextRefreshAt(current).Should().Be(next);
    }

    [Fact]
    public void Stale_Refresh_Should_Not_Postpone_New_Authentication_Schedule()
    {
        var sut = CreateSut();

        var original = AuthenticateCookie(sut);

        _clock.Advance(TimeSpan.FromMinutes(1));

        _store.Clear();

        var current = _store.Capture();

        sut.MarkAuthenticated(current);

        var next = sut.GetNextRefreshAt(current);

        _clock.Advance(TimeSpan.FromMinutes(2));

        sut.MarkRefreshed(original);

        sut.GetNextRefreshAt(current).Should().Be(next);

        sut.IsAuthenticated(current).Should().BeTrue();
    }

    [Fact]
    public void Refresh_Should_Not_Authenticate_Anonymous_Cookie_State()
    {
        var sut = CreateSut();

        var snapshot = _store.Capture();

        sut.MarkRefreshed(snapshot);

        sut.IsAuthenticated(snapshot).Should().BeFalse();
        sut.GetNextRefreshAt(snapshot).Should().BeNull();
        sut.IsDue(snapshot).Should().BeFalse();
    }

    [Fact]
    public void Previous_Epoch_Should_Not_Control_Current_Schedule()
    {
        var sut = CreateSut();

        var original = AuthenticateCookie(sut);

        _store.Clear();

        var current = _store.Capture();

        sut.IsAuthenticated(current).Should().BeFalse();
        sut.GetNextRefreshAt(current).Should().BeNull();
        sut.IsDue(current).Should().BeFalse();

        sut.MarkAuthenticated(current);

        sut.IsAuthenticated(original).Should().BeFalse();
        sut.IsAuthenticated(current).Should().BeTrue();
    }

    [Fact]
    public void Short_Lived_Jwt_Before_Initial_Validation_Should_Not_Immediately_Refresh()
    {
        _options.RefreshBeforeExpiration =
            TimeSpan.FromMinutes(1);

        var sut = CreateSut();

        _store.Replace(Token(
            "short-lived-token",
            TimeSpan.FromSeconds(30)));

        var snapshot = _store.Capture();

        sut.IsAuthenticated(snapshot).Should().BeFalse();

        sut.IsDue(snapshot).Should().BeFalse();
    }

    [Fact]
    public void Stale_Jwt_Snapshot_Should_Not_Be_Eligible_For_Refresh()
    {
        var sut = CreateSut();

        var original = AuthenticateJwt(
            sut,
            TimeSpan.FromMinutes(10));

        _clock.Advance(TimeSpan.FromMinutes(9));

        sut.IsDue(original).Should().BeTrue();

        _store.Clear();

        sut.MarkUnauthenticated(original.Epoch);

        sut.GetNextRefreshAt(original).Should().BeNull();

        sut.IsDue(original).Should().BeFalse();
    }

    [Fact]
    public void Jwt_Refresh_Without_Rotation_Should_Not_Postpone_Refresh_Due_Time()
    {
        var sut = CreateSut();

        var snapshot = AuthenticateJwt(
            sut,
            TimeSpan.FromMinutes(10));

        var originalNext = sut.GetNextRefreshAt(snapshot);

        _clock.Advance(TimeSpan.FromMinutes(9));

        sut.IsDue(snapshot).Should().BeTrue();

        sut.MarkRefreshed(snapshot);

        sut.GetNextRefreshAt(snapshot).Should().Be(originalNext);

        sut.IsDue(snapshot).Should().BeTrue();
    }

    [Fact]
    public void Initial_Validation_Should_Not_Postpone_Existing_Jwt_Schedule()
    {
        var sut = CreateSut();

        var observedAt = _clock.UtcNow;

        _store.Replace(Token("short-lived-token", TimeSpan.FromSeconds(30)));

        var snapshot = _store.Capture();

        var next = sut.GetNextRefreshAt(snapshot);

        next.Should().Be(observedAt.AddSeconds(15));

        _clock.Advance(TimeSpan.FromSeconds(10));

        sut.MarkAuthenticated(snapshot);

        sut.IsAuthenticated(snapshot).Should().BeTrue();

        sut.GetNextRefreshAt(snapshot).Should().Be(next);

        _clock.Advance(TimeSpan.FromSeconds(5));

        sut.IsDue(snapshot).Should().BeTrue();
    }

    [Fact]
    public void Same_Jwt_In_New_Generation_Should_Preserve_Refresh_Schedule()
    {
        var sut = CreateSut();

        var original = AuthenticateJwt(
            sut,
            TimeSpan.FromMinutes(10));

        var next = sut.GetNextRefreshAt(original);

        _clock.Advance(TimeSpan.FromMinutes(9));

        _store.TryRotate(
            original,
            original.Token!)
            .Should().BeTrue();

        sut.MarkRefreshed(original);

        var current = _store.Capture();

        current.Generation.Should().Be(
            original.Generation + 1);

        sut.GetNextRefreshAt(current).Should().Be(next);

        sut.IsDue(current).Should().BeTrue();
    }

    [Fact]
    public void Stale_Jwt_Generation_Should_Not_Be_Eligible_For_Refresh()
    {
        var sut = CreateSut();

        var original = AuthenticateJwt(
            sut,
            TimeSpan.FromMinutes(10));

        _clock.Advance(TimeSpan.FromMinutes(9));

        sut.IsDue(original).Should().BeTrue();

        _store.TryRotate(
            original,
            Token(
                "rotated-token",
                TimeSpan.FromMinutes(10)))
            .Should().BeTrue();

        sut.MarkRefreshed(original);

        var current = _store.Capture();

        current.Epoch.Should().Be(original.Epoch);

        sut.GetNextRefreshAt(original).Should().BeNull();
        sut.IsDue(original).Should().BeFalse();

        sut.GetNextRefreshAt(current).Should().Be(
            _clock.UtcNow.AddMinutes(9));

        sut.IsDue(current).Should().BeFalse();
    }

    [Fact]
    public void Repeated_Jwt_Schedule_Queries_Should_Not_Postpone_Refresh()
    {
        var sut = CreateSut();

        _store.Replace(Token(
            "short-lived-token",
            TimeSpan.FromSeconds(30)));

        var snapshot = _store.Capture();

        var next = sut.GetNextRefreshAt(snapshot);

        for (var i = 0; i < 14; i++)
        {
            _clock.Advance(TimeSpan.FromSeconds(1));

            sut.GetNextRefreshAt(snapshot).Should().Be(next);

            sut.IsDue(snapshot).Should().BeFalse();
        }

        _clock.Advance(TimeSpan.FromSeconds(1));

        sut.GetNextRefreshAt(snapshot).Should().Be(next);

        sut.IsDue(snapshot).Should().BeTrue();
    }

    [Theory]
    [InlineData(60)]
    [InlineData(300)]
    [InlineData(900)]
    public void Jwt_Retry_Should_Not_Use_Opaque_Interval(int intervalSeconds)
    {
        _options.Interval = TimeSpan.FromSeconds(intervalSeconds);

        var sut = CreateSut();

        var snapshot = AuthenticateJwt(sut, TimeSpan.FromSeconds(30));

        _clock.Advance(TimeSpan.FromSeconds(15));

        sut.IsDue(snapshot).Should().BeTrue();

        sut.GetRetryAt(snapshot).Should().Be(_clock.UtcNow.AddSeconds(10));
    }

    [Theory]
    [InlineData(30)]
    [InlineData(60)]
    [InlineData(300)]
    [InlineData(900)]
    public void Cookie_Retry_Should_Use_Configured_Interval(int intervalSeconds)
    {
        _options.Interval =
            TimeSpan.FromSeconds(intervalSeconds);

        var sut = CreateSut();

        var snapshot = AuthenticateCookie(sut);

        _clock.Advance(
            TimeSpan.FromSeconds(intervalSeconds));

        sut.IsDue(snapshot).Should().BeTrue();

        sut.GetRetryAt(snapshot).Should().Be(
            _clock.UtcNow.AddSeconds(intervalSeconds));
    }

    [Fact]
    public void Opaque_Retry_Should_Use_Configured_Interval()
    {
        var sut = CreateSut();

        _store.Replace(Token(
            "opaque-token",
            TimeSpan.FromHours(1),
            TokenFormat.Opaque));

        var snapshot = _store.Capture();

        sut.MarkAuthenticated(snapshot);

        _clock.Advance(TimeSpan.FromMinutes(5));

        sut.IsDue(snapshot).Should().BeTrue();

        sut.GetRetryAt(snapshot).Should().Be(
            _clock.UtcNow.AddMinutes(5));
    }

    [Fact]
    public void Jwt_Retry_Should_Not_Modify_Expiration_Schedule()
    {
        var sut = CreateSut();

        var snapshot = AuthenticateJwt(
            sut,
            TimeSpan.FromSeconds(30));

        var originalNext =
            sut.GetNextRefreshAt(snapshot);

        _clock.Advance(TimeSpan.FromSeconds(15));

        var retryAt = sut.GetRetryAt(snapshot);

        retryAt.Should().Be(
            _clock.UtcNow.AddSeconds(10));

        sut.GetNextRefreshAt(snapshot)
            .Should().Be(originalNext);

        sut.IsDue(snapshot).Should().BeTrue();
    }
}
