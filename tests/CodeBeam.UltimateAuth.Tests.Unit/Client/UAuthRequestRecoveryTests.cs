using AwesomeAssertions;
using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Moq;
using System.Security.Cryptography;

namespace CodeBeam.UltimateAuth.Tests.Unit.Client;

public sealed class UAuthRequestRecoveryTests
{
    private readonly TestClock _clock = new(new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero));

    private readonly InMemoryUAuthTokenStore _store = new();

    private readonly Mock<IUAuthRefreshCoordinator> _coordinator = new();

    private readonly SymmetricSecurityKey _signingKey = new(RandomNumberGenerator.GetBytes(32));

    private readonly string _subject = Guid.NewGuid().ToString("N");

    private readonly string _otherSubject = Guid.NewGuid().ToString("N");

    private readonly string _deviceId = Guid.NewGuid().ToString("N");

    private readonly UAuthClientAutoRefreshOptions _autoRefresh = new()
    {
        Reactive = true,
        Proactive = true,
        Interval = TimeSpan.FromMinutes(5),
        RefreshBeforeExpiration = TimeSpan.FromMinutes(1)
    };

    private readonly UAuthRefreshSchedule _schedule;

    public UAuthRequestRecoveryTests()
    {
        _schedule = new UAuthRefreshSchedule(
            _store,
            CreateOptions(),
            _clock);
    }

    private IOptions<UAuthClientOptions> CreateOptions()
    {
        return Options.Create(new UAuthClientOptions
        {
            AutoRefresh = _autoRefresh
        });
    }

    private UAuthRequestRecovery CreateSut()
    {
        return new UAuthRequestRecovery(
            _store,
            _coordinator.Object,
            _schedule,
            CreateOptions(),
            _clock);
    }

    private AccessToken Token(string value, TimeSpan? lifetime = null)
    {
        var expiresAt = _clock.UtcNow + (lifetime ?? TimeSpan.FromMinutes(10));

        var subject = value == "another-user-token"
            ? _otherSubject
            : _subject;

        var issuedAt = expiresAt <= _clock.UtcNow
            ? expiresAt.AddMinutes(-10)
            : _clock.UtcNow;

        var descriptor = new SecurityTokenDescriptor
        {
            TokenType = "uauth-access+jwt",
            Issuer = "ultimateauth-test",
            Audience = "ultimateauth-client",
            IssuedAt = issuedAt.UtcDateTime,
            NotBefore = issuedAt.UtcDateTime,
            Expires = expiresAt.UtcDateTime,

            Claims = new Dictionary<string, object>
            {
                ["sub"] = subject,
                ["tenant"] = "default",
                ["device_id"] = _deviceId,
                ["jti"] = value
            },

            SigningCredentials = new SigningCredentials(_signingKey, SecurityAlgorithms.HmacSha256)
        };

        return new AccessToken
        {
            Token = new JsonWebTokenHandler().CreateToken(descriptor),
            Format = TokenFormat.Jwt,
            ExpiresAt = expiresAt
        };
    }

    private static string ReadTokenId(string token)
    {
        return new JsonWebToken(token).Id;
    }

    private UAuthTokenSnapshot Authenticate(TimeSpan? lifetime = null)
    {
        _store.Replace(Token("original-token", lifetime));

        var snapshot = _store.Capture();

        _schedule.MarkAuthenticated(snapshot);

        return snapshot;
    }

    private UAuthTokenSnapshot AuthenticateDue()
    {
        var snapshot = Authenticate();

        _clock.Advance(TimeSpan.FromMinutes(9));

        _schedule.IsDue(snapshot).Should().BeTrue();

        return snapshot;
    }

    private UAuthTokenSnapshot Rotate(UAuthTokenSnapshot expected, string value = "rotated-token", TimeSpan? lifetime = null)
    {
        _store.TryRotate(expected, Token(value, lifetime)).Should().BeTrue();

        return _store.Capture();
    }

    private static RefreshResult Success()
    {
        return new RefreshResult
        {
            IsSuccess = true,
            Status = 204,
            Outcome = RefreshOutcome.Rotated
        };
    }

    private static RefreshResult Failure(
        int status,
        string? errorCode = null,
        RefreshOutcome outcome = RefreshOutcome.None)
    {
        return new RefreshResult
        {
            IsSuccess = false,
            Status = status,
            ErrorCode = errorCode,
            Outcome = outcome
        };
    }

    private void SetupRefresh(
        UAuthRefreshTrigger trigger,
        UAuthTokenSnapshot expected,
        Func<RefreshResult> result)
    {
        _coordinator
            .Setup(x => x.RefreshIfCurrentAsync(
                trigger,
                expected,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(result);
    }

    private void VerifyRefresh(
        UAuthRefreshTrigger trigger,
        UAuthTokenSnapshot expected,
        Times times)
    {
        _coordinator.Verify(x => x.RefreshIfCurrentAsync(
            trigger,
            expected,
            It.IsAny<CancellationToken>()),
            times);
    }

    private void VerifyNoRefresh()
    {
        _coordinator.Verify(x => x.RefreshIfCurrentAsync(
            It.IsAny<UAuthRefreshTrigger>(),
            It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Never);
    }

    // --------------------------------------------------------
    // Proactive refresh
    // --------------------------------------------------------

    [Fact]
    public async Task Prepare_Should_Not_Refresh_When_Proactive_Disabled()
    {
        var expected = AuthenticateDue();

        _autoRefresh.Proactive = false;

        var result = await CreateSut().PrepareAsync(
            TestContext.Current.CancellationToken);

        result.CanProceed.Should().BeTrue();
        result.Snapshot.Should().Be(expected);
        result.Failure.Should().BeNull();

        VerifyNoRefresh();
    }

    [Fact]
    public async Task Prepare_Should_Not_Refresh_When_Not_Authenticated()
    {
        var expected = _store.Capture();

        var result = await CreateSut().PrepareAsync(
            TestContext.Current.CancellationToken);

        result.CanProceed.Should().BeTrue();
        result.Snapshot.Should().Be(expected);

        VerifyNoRefresh();
    }

    [Fact]
    public async Task Prepare_Should_Not_Refresh_Before_Threshold()
    {
        var expected = Authenticate();

        _clock.Advance(
            TimeSpan.FromMinutes(9) -
            TimeSpan.FromMilliseconds(1));

        var result = await CreateSut().PrepareAsync(
            TestContext.Current.CancellationToken);

        result.CanProceed.Should().BeTrue();
        result.Snapshot.Should().Be(expected);

        VerifyNoRefresh();
    }

    [Theory]
    [InlineData(540)]
    [InlineData(600)]
    [InlineData(660)]
    public async Task Prepare_Should_Refresh_At_Threshold_Or_After(int elapsedSeconds)
    {
        var expected = Authenticate();

        _clock.Advance(TimeSpan.FromSeconds(elapsedSeconds));

        SetupRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            () =>
            {
                Rotate(expected);

                return Success();
            });

        var result = await CreateSut().PrepareAsync(TestContext.Current.CancellationToken);

        result.CanProceed.Should().BeTrue();
        result.Failure.Should().BeNull();

        ReadTokenId(result.Snapshot.Token!.Token).Should().Be("rotated-token");

        result.Snapshot.Epoch
            .Should().Be(expected.Epoch);

        result.Snapshot.Generation
            .Should().Be(expected.Generation + 1);

        VerifyRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            Times.Once());
    }

    [Fact]
    public async Task Prepare_Should_Proceed_When_Refresh_No_Longer_Due()
    {
        var expected = AuthenticateDue();

        SetupRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            () => Failure(0, "refresh_not_due"));

        var result = await CreateSut().PrepareAsync(
            TestContext.Current.CancellationToken);

        result.CanProceed.Should().BeTrue();
        result.Snapshot.Should().Be(expected);
        result.Failure.Should().BeNull();

        VerifyRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            Times.Once());
    }

    [Fact]
    public async Task Prepare_Should_Use_Latest_Token_When_Already_Rotated()
    {
        var expected = AuthenticateDue();

        SetupRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            () =>
            {
                Rotate(expected);

                return Failure(0, "token_changed");
            });

        var result = await CreateSut().PrepareAsync(TestContext.Current.CancellationToken);

        result.CanProceed.Should().BeTrue();
        result.Snapshot.Should().Be(_store.Capture());

        ReadTokenId(result.Snapshot.Token!.Token).Should().Be("rotated-token");
        VerifyRefresh(UAuthRefreshTrigger.Proactive, expected, Times.Once());
    }

    [Theory]
    [InlineData(400)]
    [InlineData(403)]
    [InlineData(409)]
    [InlineData(500)]
    [InlineData(503)]
    public async Task Prepare_Should_Block_Request_When_Refresh_Fails(int status)
    {
        var expected = AuthenticateDue();

        var failure = Failure(status);

        SetupRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            () => failure);

        var result = await CreateSut().PrepareAsync(
            TestContext.Current.CancellationToken);

        result.CanProceed.Should().BeFalse();
        result.Failure.Should().BeSameAs(failure);

        _store.Capture().Should().Be(expected);

        VerifyRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            Times.Once());
    }

    [Fact]
    public async Task Prepare_Should_Block_Request_When_Reauthentication_Required()
    {
        var expected = AuthenticateDue();

        var failure = Failure(
            401,
            outcome: RefreshOutcome.ReauthRequired);

        SetupRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            () =>
            {
                _store.TryClear(expected)
                    .Should().BeTrue();

                return failure;
            });

        var result = await CreateSut().PrepareAsync(
            TestContext.Current.CancellationToken);

        result.CanProceed.Should().BeFalse();
        result.Failure.Should().BeSameAs(failure);
        result.Snapshot.Token.Should().BeNull();

        result.Snapshot.Epoch
            .Should().Be(expected.Epoch + 1);

        VerifyRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            Times.Once());
    }

    // --------------------------------------------------------
    // Proactive rate limiting
    // --------------------------------------------------------

    [Theory]
    [InlineData(540, true)]
    [InlineData(599, true)]
    [InlineData(600, false)]
    [InlineData(601, false)]
    public async Task Prepare_429_Should_Proceed_Only_With_Valid_Token(
        int elapsedSeconds,
        bool canProceed)
    {
        var expected = Authenticate();

        _clock.Advance(
            TimeSpan.FromSeconds(elapsedSeconds));

        var throttle = new RefreshResult
        {
            IsSuccess = false,
            Status = 429,
            ErrorCode = "rate_limited",
            RetryAfter = TimeSpan.FromSeconds(30)
        };

        SetupRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            () => throttle);

        var result = await CreateSut().PrepareAsync(
            TestContext.Current.CancellationToken);

        result.CanProceed.Should().Be(canProceed);

        if (canProceed)
        {
            result.Failure.Should().BeNull();
        }
        else
        {
            result.Failure.Should().BeSameAs(throttle);
        }

        _store.Capture().Should().Be(expected);

        VerifyRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            Times.Once());
    }

    [Fact]
    public async Task Prepare_429_Should_Allow_Authenticated_Cookie_Only_Request()
    {
        var expected = _store.Capture();

        _schedule.MarkAuthenticated(expected);

        _clock.Advance(TimeSpan.FromMinutes(5));

        _schedule.IsDue(expected).Should().BeTrue();

        SetupRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            () => Failure(429, "rate_limited"));

        var result = await CreateSut().PrepareAsync(
            TestContext.Current.CancellationToken);

        result.CanProceed.Should().BeTrue();
        result.Snapshot.Token.Should().BeNull();
        result.Failure.Should().BeNull();

        VerifyRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            Times.Once());
    }

    [Fact]
    public async Task Prepare_429_Should_Block_When_Cookie_State_Is_No_Longer_Authenticated()
    {
        var expected = _store.Capture();

        _schedule.MarkAuthenticated(expected);

        _clock.Advance(TimeSpan.FromMinutes(5));

        var throttle = Failure(429, "rate_limited");

        SetupRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            () =>
            {
                _schedule.MarkUnauthenticated();

                return throttle;
            });

        var result = await CreateSut().PrepareAsync(
            TestContext.Current.CancellationToken);

        result.CanProceed.Should().BeFalse();
        result.Failure.Should().BeSameAs(throttle);
    }

    // --------------------------------------------------------
    // Reactive refresh
    // --------------------------------------------------------

    [Fact]
    public async Task Recover_Should_Not_Refresh_When_Reactive_Disabled()
    {
        var expected = Authenticate();

        _autoRefresh.Reactive = false;

        var result = await CreateSut().RecoverAsync(
            expected,
            TestContext.Current.CancellationToken);

        result.Should().BeNull();

        VerifyNoRefresh();
    }

    [Fact]
    public async Task Recover_Should_Not_Replay_Cookie_Only_Request()
    {
        var expected = _store.Capture();

        _schedule.MarkAuthenticated(expected);

        var result = await CreateSut().RecoverAsync(
            expected,
            TestContext.Current.CancellationToken);

        result.Should().BeNull();

        VerifyNoRefresh();
    }

    [Fact]
    public async Task Recover_Should_Return_New_Token_After_Successful_Refresh()
    {
        var expected = Authenticate();

        SetupRefresh(
            UAuthRefreshTrigger.Reactive,
            expected,
            () =>
            {
                Rotate(expected);
                return Success();
            });

        var result = await CreateSut().RecoverAsync(expected, TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result.Should().Be(_store.Capture());

        ReadTokenId(result!.Token!.Token).Should().Be("rotated-token");

        result.Epoch.Should().Be(expected.Epoch);

        result.Generation
            .Should().Be(expected.Generation + 1);

        VerifyRefresh(
            UAuthRefreshTrigger.Reactive,
            expected,
            Times.Once());
    }

    [Fact]
    public async Task Late_401_Should_Reuse_Already_Rotated_Token_Without_Refresh()
    {
        var rejected = Authenticate();
        var rotated = Rotate(rejected);
        var result = await CreateSut().RecoverAsync(rejected, TestContext.Current.CancellationToken);

        result.Should().Be(rotated);
        VerifyNoRefresh();
    }

    [Theory]
    [InlineData("original-token", 600)]
    [InlineData("rotated-token", 0)]
    [InlineData("rotated-token", -60)]
    public async Task Late_401_Should_Not_Reuse_Invalid_Rotation(string token, int lifetimeSeconds)
    {
        var rejected = Authenticate();
        Rotate(rejected, token, TimeSpan.FromSeconds(lifetimeSeconds));
        var result = await CreateSut().RecoverAsync(rejected, TestContext.Current.CancellationToken);

        result.Should().BeNull();
        VerifyNoRefresh();
    }

    [Theory]
    [InlineData(400)]
    [InlineData(401)]
    [InlineData(403)]
    [InlineData(409)]
    [InlineData(429)]
    [InlineData(500)]
    [InlineData(503)]
    public async Task Recover_Should_Not_Replay_When_Refresh_Fails(int status)
    {
        var rejected = Authenticate();

        SetupRefresh(
            UAuthRefreshTrigger.Reactive,
            rejected,
            () => Failure(status));

        var result = await CreateSut().RecoverAsync(
            rejected,
            TestContext.Current.CancellationToken);

        result.Should().BeNull();

        VerifyRefresh(
            UAuthRefreshTrigger.Reactive,
            rejected,
            Times.Once());
    }

    [Fact]
    public async Task Recover_Should_Not_Replay_When_Success_Does_Not_Rotate_Token()
    {
        var rejected = Authenticate();

        SetupRefresh(
            UAuthRefreshTrigger.Reactive,
            rejected,
            Success);

        var result = await CreateSut().RecoverAsync(
            rejected,
            TestContext.Current.CancellationToken);

        result.Should().BeNull();

        _store.Capture().Should().Be(rejected);

        VerifyRefresh(
            UAuthRefreshTrigger.Reactive,
            rejected,
            Times.Once());
    }

    [Theory]
    [InlineData("original-token", 600)]
    [InlineData("rotated-token", 0)]
    [InlineData("rotated-token", -60)]
    public async Task Recover_Should_Not_Replay_When_Rotated_Token_Is_Invalid(
        string token,
        int lifetimeSeconds)
    {
        var rejected = Authenticate();

        SetupRefresh(
            UAuthRefreshTrigger.Reactive,
            rejected,
            () =>
            {
                Rotate(
                    rejected,
                    token,
                    TimeSpan.FromSeconds(lifetimeSeconds));

                return Success();
            });

        var result = await CreateSut().RecoverAsync(
            rejected,
            TestContext.Current.CancellationToken);

        result.Should().BeNull();

        VerifyRefresh(
            UAuthRefreshTrigger.Reactive,
            rejected,
            Times.Once());
    }

    [Fact]
    public async Task Recover_Should_Use_Concurrent_Rotation_When_Coordinator_Returns_TokenChanged()
    {
        var rejected = Authenticate();

        SetupRefresh(
            UAuthRefreshTrigger.Reactive,
            rejected,
            () =>
            {
                Rotate(rejected);

                return Failure(0, "token_changed");
            });

        var result = await CreateSut().RecoverAsync(rejected, TestContext.Current.CancellationToken);

        result.Should().Be(_store.Capture());

        ReadTokenId(result!.Token!.Token).Should().Be("rotated-token");
        VerifyRefresh(UAuthRefreshTrigger.Reactive, rejected, Times.Once());
    }

    // --------------------------------------------------------
    // Authentication lifecycle
    // --------------------------------------------------------

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Recover_Should_Reject_Previous_Authentication_Epoch(bool loginAsAnotherUser)
    {
        var rejected = Authenticate();

        if (loginAsAnotherUser)
        {
            _store.Replace(Token("another-user-token"));
        }
        else
        {
            _store.Clear();
        }

        var current = _store.Capture();

        var result = await CreateSut().RecoverAsync(
            rejected,
            TestContext.Current.CancellationToken);

        result.Should().BeNull();

        _store.Capture().Should().Be(current);

        VerifyNoRefresh();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Recover_Should_Not_Replay_When_Epoch_Changes_During_Refresh(
        bool loginAsAnotherUser)
    {
        var rejected = Authenticate();

        SetupRefresh(
            UAuthRefreshTrigger.Reactive,
            rejected,
            () =>
            {
                if (loginAsAnotherUser)
                {
                    _store.Replace(Token("another-user-token"));
                }
                else
                {
                    _store.Clear();
                }

                return Success();
            });

        var result = await CreateSut().RecoverAsync(
            rejected,
            TestContext.Current.CancellationToken);

        result.Should().BeNull();

        _store.Capture().Epoch
            .Should().Be(rejected.Epoch + 1);

        VerifyRefresh(
            UAuthRefreshTrigger.Reactive,
            rejected,
            Times.Once());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Prepare_Should_Block_Request_When_Epoch_Changes_During_Refresh(
        bool loginAsAnotherUser)
    {
        var expected = AuthenticateDue();

        SetupRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            () =>
            {
                if (loginAsAnotherUser)
                {
                    _store.Replace(Token("another-user-token"));
                }
                else
                {
                    _store.Clear();
                }

                return Success();
            });

        var result = await CreateSut().PrepareAsync(
            TestContext.Current.CancellationToken);

        result.CanProceed.Should().BeFalse();
        result.Failure.Should().NotBeNull();
        result.Failure!.Status.Should().Be(401);

        result.Failure.ErrorCode
            .Should().Be("authentication_changed");

        VerifyRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            Times.Once());
    }

    // --------------------------------------------------------
    // Cancellation
    // --------------------------------------------------------

    [Fact]
    public async Task Prepare_Should_Honor_PreCancelled_Token()
    {
        AuthenticateDue();

        using var cts = new CancellationTokenSource();

        cts.Cancel();

        Func<Task> act = () =>
            CreateSut().PrepareAsync(cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        VerifyNoRefresh();
    }

    [Fact]
    public async Task Recover_Should_Honor_PreCancelled_Token()
    {
        var rejected = Authenticate();

        using var cts = new CancellationTokenSource();

        cts.Cancel();

        Func<Task> act = () =>
            CreateSut().RecoverAsync(rejected, cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        VerifyNoRefresh();
    }

    [Fact]
    public async Task Prepare_Should_Honor_Cancellation_During_Refresh()
    {
        var expected = AuthenticateDue();

        using var cts = new CancellationTokenSource();

        SetupRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            () =>
            {
                Rotate(expected);

                cts.Cancel();

                return Success();
            });

        Func<Task> act = () =>
            CreateSut().PrepareAsync(cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        ReadTokenId(_store.Read()!.Token)
            .Should().Be("rotated-token");

        VerifyRefresh(
            UAuthRefreshTrigger.Proactive,
            expected,
            Times.Once());
    }

    [Fact]
    public async Task Recover_Should_Honor_Cancellation_During_Refresh()
    {
        var rejected = Authenticate();

        using var cts = new CancellationTokenSource();

        SetupRefresh(
            UAuthRefreshTrigger.Reactive,
            rejected,
            () =>
            {
                Rotate(rejected);

                cts.Cancel();

                return Success();
            });

        Func<Task> act = () =>
            CreateSut().RecoverAsync(rejected, cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        ReadTokenId(_store.Read()!.Token)
            .Should().Be("rotated-token");

        VerifyRefresh(
            UAuthRefreshTrigger.Reactive,
            rejected,
            Times.Once());
    }

    [Fact]
    public async Task Concurrent_Recoveries_Should_Share_One_Refresh()
    {
        var rejected = Authenticate();

        var executor = new Mock<IUAuthRefreshExecutor>();

        var pendingRefresh = new TaskCompletionSource<RefreshResult>(TaskCreationOptions.RunContinuationsAsynchronously);

        executor
            .Setup(x => x.ExecuteAsync(
                UAuthRefreshTrigger.Reactive,
                rejected))
            .Returns(pendingRefresh.Task);

        var coordinator = new UAuthRefreshCoordinator(
            executor.Object,
            _store,
            _schedule);

        var sut = new UAuthRequestRecovery(
            _store,
            coordinator,
            _schedule,
            CreateOptions(),
            _clock);

        var ct = TestContext.Current.CancellationToken;

        var requests = Enumerable.Range(0, 20)
            .Select(_ => sut.RecoverAsync(rejected, ct))
            .ToArray();

        requests.All(x => !x.IsCompleted)
            .Should().BeTrue();

        executor.Verify(x => x.ExecuteAsync(
            UAuthRefreshTrigger.Reactive,
            rejected),
            Times.Once);

        var rotated = Rotate(rejected);

        pendingRefresh.SetResult(Success());

        var results = await Task.WhenAll(requests);

        foreach (var result in results)
        {
            result.Should().Be(rotated);
        }

        executor.Verify(x => x.ExecuteAsync(
            It.IsAny<UAuthRefreshTrigger>(),
            It.IsAny<UAuthTokenSnapshot>()),
            Times.Once);

        // A late response for the original token must not
        // cause another refresh after the flight completed.
        var lateResult = await sut.RecoverAsync(rejected, ct);

        lateResult.Should().Be(rotated);

        executor.Verify(x => x.ExecuteAsync(
            It.IsAny<UAuthRefreshTrigger>(),
            It.IsAny<UAuthTokenSnapshot>()),
            Times.Once);
    }

    [Fact]
    public async Task Proactive_Reactive_And_Background_Should_Share_One_Refresh()
    {
        var expected = AuthenticateDue();

        var executor = new Mock<IUAuthRefreshExecutor>();

        var pendingRefresh = new TaskCompletionSource<RefreshResult>(TaskCreationOptions.RunContinuationsAsynchronously);

        executor
            .Setup(x => x.ExecuteAsync(
                UAuthRefreshTrigger.Proactive,
                expected))
            .Returns(pendingRefresh.Task);

        var coordinator = new UAuthRefreshCoordinator(
            executor.Object,
            _store,
            _schedule);

        var sut = new UAuthRequestRecovery(
            _store,
            coordinator,
            _schedule,
            CreateOptions(),
            _clock);

        var ct = TestContext.Current.CancellationToken;

        var proactive = sut.PrepareAsync(ct);

        var reactive = sut.RecoverAsync(expected, ct);

        var background = coordinator.RefreshIfCurrentAsync(
            UAuthRefreshTrigger.Background,
            expected,
            ct);

        proactive.IsCompleted.Should().BeFalse();
        reactive.IsCompleted.Should().BeFalse();
        background.IsCompleted.Should().BeFalse();

        executor.Verify(x => x.ExecuteAsync(
            It.IsAny<UAuthRefreshTrigger>(),
            It.IsAny<UAuthTokenSnapshot>()),
            Times.Once);

        var rotated = Rotate(expected);

        _schedule.MarkRefreshed(expected);

        pendingRefresh.SetResult(Success());

        var preparation = await proactive;
        var recovered = await reactive;
        var backgroundResult = await background;

        preparation.CanProceed.Should().BeTrue();
        preparation.Snapshot.Should().Be(rotated);

        recovered.Should().Be(rotated);

        backgroundResult.IsSuccess.Should().BeTrue();

        _schedule.IsDue(rotated).Should().BeFalse();

        executor.Verify(x => x.ExecuteAsync(
            UAuthRefreshTrigger.Proactive,
            expected),
            Times.Once);

        executor.Verify(x => x.ExecuteAsync(
            It.IsAny<UAuthRefreshTrigger>(),
            It.IsAny<UAuthTokenSnapshot>()),
            Times.Once);
    }
}
