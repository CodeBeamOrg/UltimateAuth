using AwesomeAssertions;
using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Diagnostics;
using CodeBeam.UltimateAuth.Client.Events;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.Extensions.Options;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit.Client;

public sealed class UAuthRefreshExecutorTests
{
    private readonly Mock<IUAuthRefreshTransport> _transport = new();
    private readonly Mock<IUAuthClientEvents> _events = new();
    private readonly InMemoryUAuthTokenStore _store = new();
    private readonly UAuthClientDiagnostics _diagnostics = new();
    private readonly TestClock _clock = new();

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
            _diagnostics);
    }

    private static AccessToken Token(string value)
        => new()
        {
            Token = value,
            Format = TokenFormat.Jwt,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10)
        };

    [Fact]
    public async Task Manual_refresh_tracks_manual_diagnostics()
    {
        _transport
            .Setup(x => x.SendAsync(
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
            .Setup(x => x.SendAsync(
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
            .Setup(x => x.SendAsync(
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
        var existing = Token("old-token");
        _store.Replace(existing);

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "rotated",
                AccessToken = "Bearer new-token",
                AccessTokenFormat = "jwt",
                AccessTokenHeaderFormat = "bearer",
                AccessTokenExpiresAt =
                    DateTimeOffset.UtcNow
                        .AddMinutes(10)
                        .ToString("O")
            });

        var result = await CreateSut().ExecuteAsync(
            UAuthRefreshTrigger.Reactive,
            expected);

        result.IsSuccess.Should().BeTrue();

        var current = _store.Capture();

        current.Token!.Token.Should().Be("new-token");
        current.Epoch.Should().Be(expected.Epoch);
        current.Generation.Should().Be(expected.Generation + 1);

        _diagnostics.RefreshRotatedCount.Should().Be(1);
    }

    [Fact]
    public async Task Refresh_without_new_access_token_preserves_token()
    {
        var existing = Token("existing-token");
        _store.Replace(existing);

        var expected = _store.Capture();

        _transport
            .Setup(x => x.SendAsync(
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
            .Setup(x => x.SendAsync(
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
            x => x.SendAsync(
                It.IsAny<CancellationToken>()),
            Times.Once);
    }
}
