using AwesomeAssertions;
using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Diagnostics;
using CodeBeam.UltimateAuth.Client.Errors;
using CodeBeam.UltimateAuth.Client.Events;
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

public sealed class UAuthRefreshExecutorTests
{
    private readonly Mock<IUAuthRefreshTransport> _transport = new();
    private readonly Mock<IUAuthClientEvents> _events = new();
    private readonly InMemoryUAuthTokenStore _store = new();
    private readonly UAuthClientDiagnostics _diagnostics = new();
    private readonly TestClock _clock = new();


    private readonly SymmetricSecurityKey _signingKey = new(RandomNumberGenerator.GetBytes(32));

    private readonly string _subject = Guid.NewGuid().ToString("N");

    private readonly string _deviceId = Guid.NewGuid().ToString("N");

    private UAuthRefreshExecutor CreateSut()
    {
        _events
            .Setup(x => x.PublishAsync(It.IsAny<UAuthStateEventArgs>()))
            .Returns(Task.CompletedTask);

        _events
            .Setup(x => x.PublishAsync(
                It.IsAny<UAuthStateEventArgs<long>>()))
            .Returns(Task.CompletedTask);

        var options = Options.Create(new UAuthClientOptions());

        var schedule = new UAuthRefreshSchedule(
            _store,
            options,
            _clock);

        return new UAuthRefreshExecutor(
            _transport.Object,
            _events.Object,
            _store,
            schedule,
            _diagnostics,
            _clock);
    }

    private AccessToken Token(string value)
    {
        return new AccessToken
        {
            Token = value,
            Format = TokenFormat.Jwt,
            ExpiresAt = _clock.UtcNow.AddMinutes(10)
        };
    }

    [Fact]
    public async Task Manual_refresh_tracks_manual_diagnostics()
    {
        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "touched"
            });

        var result = await CreateSut().ExecuteAsync(
            UAuthRefreshTrigger.Manual,
            _store.Capture());

        result.IsSuccess.Should().BeTrue();
        result.Outcome.Should().Be(RefreshOutcome.Touched);

        _diagnostics.ManualRefreshCount.Should().Be(1);
        _diagnostics.RefreshTouchedCount.Should().Be(1);
    }

    [Fact]
    public async Task Recovery_401_preserves_existing_token()
    {
        var existing = Token("existing-token");
        _store.Replace(existing);

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = false,
                Status = 401
            });

        var result = await CreateSut().ExecuteAsync(
            UAuthRefreshTrigger.Recovery,
            expected);

        result.IsSuccess.Should().BeFalse();
        result.Outcome.Should().Be(
            RefreshOutcome.ReauthRequired);

        _store.Read().Should().BeSameAs(existing);

        var current = _store.Capture();

        current.Epoch.Should().Be(expected.Epoch);
        current.Generation.Should().Be(expected.Generation);

        _events.Verify(
            x => x.PublishAsync(
                It.IsAny<UAuthStateEventArgs>()),
            Times.Never);

        _events.Verify(
            x => x.PublishAsync(
                It.IsAny<UAuthStateEventArgs<long>>()),
            Times.Never);
    }

    [Fact]
    public async Task Manual_401_clears_token_and_publishes_event()
    {
        _store.Replace(Token("old-token"));

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = false,
                Status = 401
            });

        var result = await CreateSut().ExecuteAsync(
            UAuthRefreshTrigger.Manual,
            expected);

        result.Outcome.Should().Be(
            RefreshOutcome.ReauthRequired);

        var current = _store.Capture();

        current.Token.Should().BeNull();
        current.Epoch.Should().Be(expected.Epoch + 1);
        current.Generation.Should().Be(expected.Generation + 1);

        _diagnostics.RefreshReauthRequiredCount
            .Should().Be(1);

        _events.Verify(
            x => x.PublishAsync(
                It.Is<UAuthStateEventArgs<long>>(args =>
                    args.Type == UAuthStateEvent.ReauthenticationRequired &&
                    args.RefreshMode == UAuthStateEventHandlingMode.Patch &&
                    args.Payload == current.Epoch)),
            Times.Once);
    }

    [Fact]
    public async Task Successful_refresh_replaces_access_token()
    {
        var existing = CreateJwtToken();
        var replacement = CreateJwtToken();

        replacement.Token.Should().NotBe(existing.Token);

        _store.Replace(existing);

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "rotated",

                AccessToken = $"Bearer {replacement.Token}",
                AccessTokenFormat = "jwt",
                AccessTokenHeaderFormat = "bearer",

                AccessTokenExpiresAt =
                    replacement.ExpiresAt.ToString("O")
            });

        var result = await CreateSut().ExecuteAsync(
            UAuthRefreshTrigger.Reactive,
            expected);

        result.IsSuccess.Should().BeTrue();

        var current = _store.Capture();

        current.Token!.Token.Should().Be(replacement.Token);

        current.Epoch.Should().Be(expected.Epoch);

        current.Generation.Should().Be(
            expected.Generation + 1);

        _diagnostics.RefreshRotatedCount.Should().Be(1);
    }

    [Fact]
    public async Task Refresh_without_new_access_token_preserves_token()
    {
        var existing = Token("existing-token");
        _store.Replace(existing);

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "no-op"
            });

        var result = await CreateSut().ExecuteAsync(
            UAuthRefreshTrigger.Background,
            expected);

        result.IsSuccess.Should().BeTrue();

        var current = _store.Capture();

        current.Token.Should().BeSameAs(existing);
        current.Epoch.Should().Be(expected.Epoch);
        current.Generation.Should().Be(expected.Generation);
    }

    [Fact]
    public async Task Rate_limit_is_not_retried_immediately()
    {
        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = false,
                Status = 429,
                RetryAfter = "60"
            });

        var sut = CreateSut();

        var first = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Reactive,
            _store.Capture());

        var second = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Manual,
            _store.Capture());

        first.Status.Should().Be(429);
        second.Status.Should().Be(429);
        second.RetryAfter.Should().NotBeNull();

        _transport.Verify(
            x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Successful_Refresh_From_Previous_Epoch_Should_Not_Rotate_Current_Token(bool loginAsAnotherUser)
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        var pending = new TaskCompletionSource<UAuthTransportResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .Returns(pending.Task);

        var refresh = sut.ExecuteAsync(
            UAuthRefreshTrigger.Reactive,
            expected);

        refresh.IsCompleted.Should().BeFalse();

        if (loginAsAnotherUser)
        {
            _store.Replace(Token("another-user-token"));
        }
        else
        {
            _store.Clear();
        }

        var current = _store.Capture();

        pending.SetResult(new UAuthTransportResult
        {
            Ok = true,
            Status = 204,
            RefreshOutcome = "rotated",
            AccessToken = "Bearer stale-token",
            AccessTokenFormat = "jwt",
            AccessTokenHeaderFormat = "bearer",
            AccessTokenExpiresAt = _clock.UtcNow
                .AddMinutes(10)
                .ToString("O")
        });

        var result = await refresh;

        result.IsSuccess.Should().BeFalse();
        result.ErrorCode.Should().Be("stale_refresh");
        result.Outcome.Should().Be(RefreshOutcome.None);

        _store.Capture().Should().Be(current);

        _transport.Verify(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task Successful_Refresh_From_Previous_Generation_Should_Not_Overwrite_Current_Token()
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        var pending = new TaskCompletionSource<UAuthTransportResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .Returns(pending.Task);

        var refresh = sut.ExecuteAsync(
            UAuthRefreshTrigger.Proactive,
            expected);

        _store.TryRotate(
            expected,
            Token("current-token"))
            .Should().BeTrue();

        var current = _store.Capture();

        pending.SetResult(new UAuthTransportResult
        {
            Ok = true,
            Status = 204,
            RefreshOutcome = "rotated",
            AccessToken = "Bearer stale-token",
            AccessTokenFormat = "jwt",
            AccessTokenHeaderFormat = "bearer",
            AccessTokenExpiresAt = _clock.UtcNow
                .AddMinutes(10)
                .ToString("O")
        });

        var result = await refresh;

        result.IsSuccess.Should().BeFalse();
        result.ErrorCode.Should().Be("stale_refresh");

        _store.Capture().Should().Be(current);

        _store.Read()!.Token.Should().Be("current-token");

        current.Epoch.Should().Be(expected.Epoch);

        current.Generation.Should().Be(
            expected.Generation + 1);
    }

    [Theory]
    [InlineData(UAuthRefreshTrigger.Manual)]
    [InlineData(UAuthRefreshTrigger.Reactive)]
    [InlineData(UAuthRefreshTrigger.Proactive)]
    [InlineData(UAuthRefreshTrigger.Background)]
    [InlineData(UAuthRefreshTrigger.Recovery)]
    public async Task Stale_Snapshot_Should_Not_Execute_Transport(UAuthRefreshTrigger trigger)
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        _store.Replace(Token("another-user-token"));

        var current = _store.Capture();

        var result = await sut.ExecuteAsync(
            trigger,
            expected);

        result.IsSuccess.Should().BeFalse();
        result.ErrorCode.Should().Be("stale_refresh");
        result.Outcome.Should().Be(RefreshOutcome.None);

        _store.Capture().Should().Be(current);

        _transport.Verify(x => x.SendAsync(
            It.IsAny<CancellationToken>()),
            Times.Never);
    }

    [Theory]
    [InlineData(UAuthRefreshTrigger.Manual)]
    [InlineData(UAuthRefreshTrigger.Reactive)]
    [InlineData(UAuthRefreshTrigger.Proactive)]
    [InlineData(UAuthRefreshTrigger.Background)]
    [InlineData(UAuthRefreshTrigger.Recovery)]
    public async Task Unauthorized_From_Previous_Epoch_Should_Not_Clear_New_Authentication(UAuthRefreshTrigger trigger)
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        var pending = new TaskCompletionSource<UAuthTransportResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .Returns(pending.Task);

        var refresh = sut.ExecuteAsync(trigger, expected);

        _store.Replace(Token("another-user-token"));

        var current = _store.Capture();

        pending.SetResult(new UAuthTransportResult
        {
            Ok = false,
            Status = 401
        });

        var result = await refresh;

        result.IsSuccess.Should().BeFalse();
        result.Status.Should().Be(401);
        result.ErrorCode.Should().Be("stale_refresh");
        result.Outcome.Should().Be(RefreshOutcome.None);

        _store.Capture().Should().Be(current);

        _store.Read()!.Token
            .Should().Be("another-user-token");

        _events.Verify(x => x.PublishAsync(
            It.IsAny<UAuthStateEventArgs<long>>()),
            Times.Never);
    }

    [Fact]
    public async Task Unauthorized_From_Previous_Generation_Should_Not_Clear_Rotated_Token()
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        var pending = new TaskCompletionSource<UAuthTransportResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .Returns(pending.Task);

        var refresh = sut.ExecuteAsync(
            UAuthRefreshTrigger.Reactive,
            expected);

        _store.TryRotate(
            expected,
            Token("rotated-token"))
            .Should().BeTrue();

        var current = _store.Capture();

        pending.SetResult(new UAuthTransportResult
        {
            Ok = false,
            Status = 401
        });

        var result = await refresh;

        result.IsSuccess.Should().BeFalse();
        result.ErrorCode.Should().Be("stale_refresh");

        _store.Capture().Should().Be(current);

        _events.Verify(x => x.PublishAsync(
            It.IsAny<UAuthStateEventArgs<long>>()),
            Times.Never);
    }

    [Theory]
    [InlineData(UAuthRefreshTrigger.Manual)]
    [InlineData(UAuthRefreshTrigger.Reactive)]
    [InlineData(UAuthRefreshTrigger.Proactive)]
    [InlineData(UAuthRefreshTrigger.Background)]
    public async Task Authoritative_Unauthorized_Should_Clear_Authentication(UAuthRefreshTrigger trigger)
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = false,
                Status = 401
            });

        var result = await sut.ExecuteAsync(
            trigger,
            expected);

        result.IsSuccess.Should().BeFalse();
        result.Status.Should().Be(401);
        result.Outcome.Should().Be(
            RefreshOutcome.ReauthRequired);

        var current = _store.Capture();

        current.Token.Should().BeNull();

        current.Epoch.Should().Be(expected.Epoch + 1);

        current.Generation.Should().Be(
            expected.Generation + 1);

        _events.Verify(x => x.PublishAsync(
            It.Is<UAuthStateEventArgs<long>>(e =>
                e.Type == UAuthStateEvent.ReauthenticationRequired &&
                e.Payload == current.Epoch)),
            Times.Once);
    }

    [Fact]
    public async Task Recovery_Unauthorized_Should_Preserve_Entire_Authentication_Snapshot()
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = false,
                Status = 401
            });

        var result = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Recovery,
            expected);

        result.IsSuccess.Should().BeFalse();
        result.Status.Should().Be(401);
        result.Outcome.Should().Be(
            RefreshOutcome.ReauthRequired);

        _store.Capture().Should().Be(expected);

        _events.Verify(x => x.PublishAsync(
            It.IsAny<UAuthStateEventArgs<long>>()),
            Times.Never);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(500)]
    [InlineData(502)]
    [InlineData(503)]
    [InlineData(504)]
    public async Task Transport_Failure_Should_Preserve_Authentication(int status)
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = false,
                Status = status
            });

        Func<Task> act = () => sut.ExecuteAsync(
            UAuthRefreshTrigger.Reactive,
            expected);

        await act.Should()
            .ThrowAsync<UAuthTransportException>();

        _store.Capture().Should().Be(expected);

        _events.Verify(x => x.PublishAsync(
            It.IsAny<UAuthStateEventArgs<long>>()),
            Times.Never);
    }

    [Theory]
    [InlineData(100)]
    [InlineData(199)]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(307)]
    [InlineData(308)]
    [InlineData(600)]
    public async Task Invalid_Http_Status_Should_Preserve_Authentication(int status)
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = false,
                Status = status
            });

        Func<Task> act = () => sut.ExecuteAsync(
            UAuthRefreshTrigger.Manual,
            expected);

        await act.Should()
            .ThrowAsync<UAuthProtocolException>();

        _store.Capture().Should().Be(expected);

        _events.Verify(x => x.PublishAsync(
            It.IsAny<UAuthStateEventArgs<long>>()),
            Times.Never);
    }

    [Theory]
    [InlineData(400)]
    [InlineData(403)]
    [InlineData(404)]
    [InlineData(409)]
    [InlineData(422)]
    public async Task Client_Error_Should_Not_Clear_Authentication(int status)
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = false,
                Status = status
            });

        var result = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Manual,
            expected);

        result.IsSuccess.Should().BeFalse();
        result.Status.Should().Be(status);

        _store.Capture().Should().Be(expected);

        _events.Verify(x => x.PublishAsync(
            It.IsAny<UAuthStateEventArgs<long>>()),
            Times.Never);
    }

    [Fact]
    public async Task Transport_Exception_Should_Not_Prevent_Later_Refresh()
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        _transport
            .SetupSequence(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(new UAuthTransportException(
                "Network error."))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "touched"
            });

        Func<Task> first = () => sut.ExecuteAsync(
            UAuthRefreshTrigger.Manual,
            expected);

        await first.Should()
            .ThrowAsync<UAuthTransportException>();

        _store.Capture().Should().Be(expected);

        var second = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Manual,
            expected);

        second.IsSuccess.Should().BeTrue();
        second.Status.Should().Be(204);

        _transport.Verify(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task Rate_Limit_Should_Not_Carry_Over_To_New_Authentication_Epoch()
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        _transport
            .SetupSequence(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = false,
                Status = 429,
                RetryAfter = "120"
            })
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "touched"
            });

        var first = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Reactive,
            expected);

        first.Status.Should().Be(429);

        var throttled = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Proactive,
            expected);

        throttled.Status.Should().Be(429);

        _transport.Verify(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Once);

        _store.Replace(Token("another-user-token"));

        var current = _store.Capture();

        var second = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Manual,
            current);

        second.IsSuccess.Should().BeTrue();

        _store.Capture().Should().Be(current);

        _transport.Verify(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task Rate_Limit_From_Previous_Epoch_Should_Not_Throttle_Current_Authentication()
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        var pending = new TaskCompletionSource<UAuthTransportResult>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        _transport
            .SetupSequence(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .Returns(pending.Task)
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "touched"
            });

        var refresh = sut.ExecuteAsync(
            UAuthRefreshTrigger.Reactive,
            expected);

        _store.Replace(Token("another-user-token"));

        var current = _store.Capture();

        pending.SetResult(new UAuthTransportResult
        {
            Ok = false,
            Status = 429,
            RetryAfter = "120"
        });

        var stale = await refresh;

        stale.IsSuccess.Should().BeFalse();
        stale.ErrorCode.Should().Be("stale_refresh");

        var result = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Reactive,
            current);

        result.IsSuccess.Should().BeTrue();

        _store.Capture().Should().Be(current);

        _transport.Verify(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Exactly(2));
    }

    [Theory]
    [InlineData(UAuthRefreshTrigger.Manual)]
    [InlineData(UAuthRefreshTrigger.Reactive)]
    [InlineData(UAuthRefreshTrigger.Proactive)]
    [InlineData(UAuthRefreshTrigger.Background)]
    [InlineData(UAuthRefreshTrigger.Recovery)]
    public async Task All_Refresh_Triggers_Should_Respect_Existing_Throttle(UAuthRefreshTrigger trigger)
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = false,
                Status = 429,
                RetryAfter = "120"
            });

        var first = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Manual,
            expected);

        var second = await sut.ExecuteAsync(
            trigger,
            expected);

        first.Status.Should().Be(429);
        second.Status.Should().Be(429);

        second.IsSuccess.Should().BeFalse();
        second.ErrorCode.Should().Be("rate_limited");

        second.RetryAfter.Should().NotBeNull();

        second.RetryAfter!.Value.Should()
            .BeGreaterThan(TimeSpan.Zero);

        second.RetryAfter.Value.Should()
            .BeLessThanOrEqualTo(first.RetryAfter!.Value);

        _store.Capture().Should().Be(expected);

        _transport.Verify(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task Rate_Limit_Should_Expire_According_To_Client_Clock()
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        _transport
            .SetupSequence(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = false,
                Status = 429,
                RetryAfter = "30"
            })
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "touched"
            });

        var first = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Manual,
            expected);

        first.Status.Should().Be(429);

        _clock.Advance(TimeSpan.FromSeconds(29));

        var throttled = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Reactive,
            expected);

        throttled.Status.Should().Be(429);

        _transport.Verify(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Once);

        _clock.Advance(TimeSpan.FromSeconds(1));

        var result = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Reactive,
            expected);

        result.IsSuccess.Should().BeTrue();
        result.Status.Should().Be(204);

        _transport.Verify(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Exactly(2));
    }

    [Fact]
    public async Task Expired_Refresh_Token_Response_Should_Preserve_Existing_Valid_Token()
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "rotated",
                AccessToken = "Bearer expired-token",
                AccessTokenFormat = "jwt",
                AccessTokenHeaderFormat = "bearer",
                AccessTokenExpiresAt = _clock.UtcNow
                    .AddMinutes(-1)
                    .ToString("O")
            });

        Func<Task> act = () => sut.ExecuteAsync(
            UAuthRefreshTrigger.Proactive,
            expected);

        await act.Should()
            .ThrowAsync<UAuthProtocolException>();

        _store.Capture().Should().Be(expected);

        _store.Read()!.Token.Should().Be("original-token");

        _events.Verify(x => x.PublishAsync(
            It.IsAny<UAuthStateEventArgs<long>>()),
            Times.Never);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Proactive_Refresh_Without_New_Jwt_Should_Not_Immediately_Repeat(bool returnSameToken)
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        var response = new UAuthTransportResult
        {
            Ok = true,
            Status = 204,
            RefreshOutcome = "touched",
            AccessToken = returnSameToken
                ? "Bearer original-token"
                : null,
            AccessTokenFormat = returnSameToken
                ? "jwt"
                : null,
            AccessTokenHeaderFormat = returnSameToken
                ? "bearer"
                : null,
            AccessTokenExpiresAt = returnSameToken
                ? expected.Token!.ExpiresAt.ToString("O")
                : null
        };

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(response);

        await sut.ExecuteAsync(
            UAuthRefreshTrigger.Proactive,
            expected);

        var current = _store.Capture();

        await sut.ExecuteAsync(
            UAuthRefreshTrigger.Proactive,
            current);

        _store.Read()!.Token.Should().Be("original-token");

        _store.Read()!.ExpiresAt.Should().Be(
            expected.Token!.ExpiresAt);

        _transport.Verify(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task No_Rotation_Backoff_Should_Expire_According_To_Client_Clock()
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "touched"
            });

        var first = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Proactive,
            expected);

        first.IsSuccess.Should().BeTrue();

        _clock.Advance(TimeSpan.FromSeconds(9));

        var deferred = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Proactive,
            expected);

        deferred.IsSuccess.Should().BeTrue();
        deferred.Outcome.Should().Be(RefreshOutcome.NoOp);

        _transport.Verify(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Once);

        _clock.Advance(TimeSpan.FromSeconds(1));

        var second = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Proactive,
            expected);

        second.IsSuccess.Should().BeTrue();

        _transport.Verify(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Exactly(2));
    }

    [Theory]
    [InlineData(UAuthRefreshTrigger.Proactive, 1)]
    [InlineData(UAuthRefreshTrigger.Background, 1)]
    [InlineData(UAuthRefreshTrigger.Manual, 2)]
    [InlineData(UAuthRefreshTrigger.Reactive, 2)]
    [InlineData(UAuthRefreshTrigger.Recovery, 2)]
    public async Task No_Rotation_Backoff_Should_Respect_Trigger(UAuthRefreshTrigger trigger, int expectedTransportCalls)
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "touched"
            });

        await sut.ExecuteAsync(
            UAuthRefreshTrigger.Proactive,
            expected);

        var result = await sut.ExecuteAsync(
            trigger,
            expected);

        result.IsSuccess.Should().BeTrue();

        _transport.Verify(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Exactly(expectedTransportCalls));

        _store.Capture().Should().Be(expected);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task No_Rotation_Backoff_Should_Not_Carry_Over_To_New_Credential(bool newEpoch)
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "touched"
            });

        await sut.ExecuteAsync(
            UAuthRefreshTrigger.Proactive,
            expected);

        if (newEpoch)
        {
            // Even the same token value must not inherit
            // state from a previous authentication lifecycle.
            _store.Replace(Token("original-token"));
        }
        else
        {
            _store.TryRotate(
                expected,
                Token("new-token"))
                .Should().BeTrue();
        }

        var current = _store.Capture();

        var result = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Proactive,
            current);

        result.IsSuccess.Should().BeTrue();

        _transport.Verify(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Exactly(2));

        _store.Capture().Should().Be(current);
    }

    [Fact]
    public async Task Expired_Jwt_During_No_Rotation_Backoff_Should_Not_Report_Success()
    {
        var sut = CreateSut();

        _store.Replace(new AccessToken
        {
            Token = "short-lived-token",
            Format = TokenFormat.Jwt,
            ExpiresAt = _clock.UtcNow.AddSeconds(5)
        });

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "touched"
            });

        var first = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Proactive,
            expected);

        first.IsSuccess.Should().BeTrue();

        _clock.Advance(TimeSpan.FromSeconds(5));

        var result = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Proactive,
            expected);

        result.IsSuccess.Should().BeFalse();
        result.Status.Should().Be(401);

        result.ErrorCode.Should().Be(
            "access_token_not_rotated");

        result.Outcome.Should().Be(RefreshOutcome.None);

        _store.Capture().Should().Be(expected);

        _transport.Verify(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Once);

        _events.Verify(x => x.PublishAsync(
            It.IsAny<UAuthStateEventArgs<long>>()),
            Times.Never);
    }

    [Fact]
    public async Task Same_Jwt_Response_Should_Not_Increment_Generation()
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "touched",
                AccessToken = "Bearer original-token",
                AccessTokenFormat = "jwt",
                AccessTokenHeaderFormat = "bearer",
                AccessTokenExpiresAt =
                    expected.Token!.ExpiresAt.ToString("O")
            });

        var result = await sut.ExecuteAsync(
            UAuthRefreshTrigger.Proactive,
            expected);

        result.IsSuccess.Should().BeTrue();

        _store.Capture().Should().Be(expected);

        _store.Capture().Generation
            .Should().Be(expected.Generation);
    }

    [Fact]
    public async Task Same_Jwt_With_Different_Expiration_Should_Be_Rejected()
    {
        var sut = CreateSut();

        _store.Replace(Token("original-token"));

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "rotated",
                AccessToken = "Bearer original-token",
                AccessTokenFormat = "jwt",
                AccessTokenHeaderFormat = "bearer",
                AccessTokenExpiresAt =
                    expected.Token!.ExpiresAt
                        .AddMinutes(10)
                        .ToString("O")
            });

        Func<Task> act = () => sut.ExecuteAsync(
            UAuthRefreshTrigger.Proactive,
            expected);

        await act.Should()
            .ThrowAsync<UAuthProtocolException>();

        _store.Capture().Should().Be(expected);
    }

    [Fact]
    public async Task Refresh_With_Malformed_Replacement_Jwt_Should_Reject()
    {
        var existing = CreateJwtToken();

        _store.Replace(existing);

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "rotated",

                AccessToken = "Bearer malformed-token",
                AccessTokenFormat = "jwt",
                AccessTokenHeaderFormat = "bearer",

                AccessTokenExpiresAt =
                    _clock.UtcNow.AddMinutes(10).ToString("O")
            });

        var result = await CreateSut().ExecuteAsync(
            UAuthRefreshTrigger.Reactive,
            expected);

        result.IsSuccess.Should().BeFalse();

        result.Outcome.Should().Be(
            RefreshOutcome.ReauthRequired);

        var current = _store.Capture();

        current.Token.Should().BeNull();

        current.Epoch.Should().Be(expected.Epoch + 1);
    }


    private AccessToken CreateJwtToken()
    {
        var expiresAt = _clock.UtcNow.AddMinutes(10);

        var descriptor = new SecurityTokenDescriptor
        {
            TokenType = "uauth-access+jwt",

            Issuer = "ultimateauth-test",
            Audience = "ultimateauth-client",

            IssuedAt = _clock.UtcNow.UtcDateTime,
            NotBefore = _clock.UtcNow.UtcDateTime,
            Expires = expiresAt.UtcDateTime,

            Claims = new Dictionary<string, object>
            {
                ["sub"] = _subject,
                ["tenant"] = "default",
                ["device_id"] = _deviceId,
                ["jti"] = Guid.NewGuid().ToString("N")
            },

            SigningCredentials = new SigningCredentials(
                _signingKey,
                SecurityAlgorithms.HmacSha256)
        };

        return new AccessToken
        {
            Token = new JsonWebTokenHandler().CreateToken(descriptor),
            Format = TokenFormat.Jwt,
            ExpiresAt = expiresAt
        };
    }
}
