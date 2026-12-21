using AwesomeAssertions;
using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Diagnostics;
using CodeBeam.UltimateAuth.Client.Events;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Moq;
using System.Security.Claims;
using System.Security.Cryptography;

namespace CodeBeam.UltimateAuth.Tests.Unit.Client;

public sealed class UAuthRefreshIdentityContinuityTests
{
    private readonly TestClock _clock = new(new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero));

    private readonly SymmetricSecurityKey _signingKey = new(RandomNumberGenerator.GetBytes(32));

    private readonly string _tenant = "default";

    private readonly string _deviceId = Guid.NewGuid().ToString("N");

    private readonly Mock<IUAuthRefreshTransport> _transport = new(MockBehavior.Strict);

    private readonly Mock<IUAuthClientEvents> _events = new();

    private readonly InMemoryUAuthTokenStore _store = new();

    private readonly InMemoryUAuthTokenStore _otherStore = new();

    private readonly UAuthClientDiagnostics _diagnostics = new();

    private readonly UAuthRefreshSchedule _schedule;
    private readonly UAuthRefreshExecutor _executor;
    private readonly UAuthRequestRecovery _recovery;

    private readonly string _alice = Guid.NewGuid().ToString();
    private readonly string _bob = Guid.NewGuid().ToString();

    public UAuthRefreshIdentityContinuityTests()
    {
        var options = Options.Create(new UAuthClientOptions
        {
            AutoRefresh = new UAuthClientAutoRefreshOptions
            {
                Reactive = true,
                Proactive = true,
                Interval = TimeSpan.FromMinutes(5),
                RefreshBeforeExpiration = TimeSpan.FromMinutes(1)
            }
        });

        _events
            .Setup(x => x.PublishAsync(
                It.IsAny<UAuthStateEventArgs>()))
            .Returns(Task.CompletedTask);

        _events
            .Setup(x => x.PublishAsync(
                It.IsAny<UAuthStateEventArgs<long>>()))
            .Returns(Task.CompletedTask);

        _schedule = new UAuthRefreshSchedule(
            _store,
            options,
            _clock);

        _executor = new UAuthRefreshExecutor(
            _transport.Object,
            _events.Object,
            _store,
            _schedule,
            _diagnostics,
            _clock);

        var coordinator = new UAuthRefreshCoordinator(
            _executor,
            _store,
            _schedule);

        _recovery = new UAuthRequestRecovery(
            _store,
            coordinator,
            _schedule,
            options,
            _clock);
    }

    [Theory]
    [InlineData(UAuthRefreshTrigger.Proactive)]
    [InlineData(UAuthRefreshTrigger.Reactive)]
    [InlineData(UAuthRefreshTrigger.Background)]
    [InlineData(UAuthRefreshTrigger.Manual)]
    [InlineData(UAuthRefreshTrigger.Recovery)]
    public async Task Refresh_Should_Not_Silently_Replace_Authenticated_Identity(
    UAuthRefreshTrigger trigger)
    {
        var expected = AuthenticateAlice();

        // Another browser scope signs in as Bob.
        var bobToken = AuthenticateBobInOtherScope();

        // Alice's local authentication state has not changed.
        _store.Capture().Should().Be(expected);

        // Simulate the shared refresh cookie now belonging to Bob.
        ReturnRefreshToken(bobToken);

        var result = await _executor.ExecuteAsync(
            trigger,
            expected);

        var current = _store.Capture();

        result.IsSuccess.Should().BeFalse(
            "refresh must not silently switch authenticated accounts");

        ReadSubject(current.Token).Should().NotBe(
            _bob,
            "Bob's access token must not be installed in Alice's scope");

        ReadSubject(_otherStore.Read()).Should().Be(_bob);

        _transport.Verify(
            x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task ProactiveRefresh_WhenSharedCookieChangesAccount_ShouldBlockPendingRequest()
    {
        var expected = AuthenticateAlice();

        _clock.Advance(TimeSpan.FromMinutes(9));

        _schedule.IsDue(expected).Should().BeTrue();

        var bobToken = AuthenticateBobInOtherScope();

        _store.Capture().Should().Be(expected);

        ReturnRefreshToken(bobToken);

        var preparation = await _recovery.PrepareAsync(
            TestContext.Current.CancellationToken);

        preparation.CanProceed.Should().BeFalse(
            "an operation prepared for Alice must not proceed as Bob");

        preparation.Failure.Should().NotBeNull();

        ReadSubject(_store.Read()).Should().NotBe(_bob);

        _transport.Verify(
            x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task ReactiveRefresh_WhenSharedCookieChangesAccount_ShouldNotReplayRequest()
    {
        var rejected = AuthenticateAlice();

        var bobToken = AuthenticateBobInOtherScope();

        _store.Capture().Should().Be(rejected);

        ReturnRefreshToken(bobToken);

        var recovered = await _recovery.RecoverAsync(
            rejected,
            TestContext.Current.CancellationToken);

        recovered.Should().BeNull(
            "a request rejected under Alice must not be replayed under Bob");

        ReadSubject(_store.Read()).Should().NotBe(_bob);

        _transport.Verify(
            x => x.SendAsync(It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task ProactiveRefresh_WhenIdentityIsUnchanged_ShouldAllowPendingRequest()
    {
        var expected = AuthenticateAlice();

        _clock.Advance(TimeSpan.FromMinutes(9));

        _schedule.IsDue(expected).Should().BeTrue();

        var replacement = CreateToken(_alice);

        ReturnRefreshToken(replacement);

        var preparation = await _recovery.PrepareAsync(
            TestContext.Current.CancellationToken);

        preparation.CanProceed.Should().BeTrue();

        preparation.Failure.Should().BeNull();

        preparation.Snapshot.Token!.Token
            .Should().Be(replacement.Token);

        ReadSubject(preparation.Snapshot.Token)
            .Should().Be(_alice);

        preparation.Snapshot.Epoch
            .Should().Be(expected.Epoch);

        preparation.Snapshot.Generation
            .Should().Be(expected.Generation + 1);
    }

    [Fact]
    public async Task ReactiveRefresh_WhenIdentityIsUnchanged_ShouldAllowReplay()
    {
        var rejected = AuthenticateAlice();

        var replacement = CreateToken(_alice);

        ReturnRefreshToken(replacement);

        var recovered = await _recovery.RecoverAsync(
            rejected,
            TestContext.Current.CancellationToken);

        recovered.Should().NotBeNull();

        recovered!.Token!.Token
            .Should().Be(replacement.Token);

        ReadSubject(recovered.Token)
            .Should().Be(_alice);

        recovered.Epoch
            .Should().Be(rejected.Epoch);

        recovered.Generation
            .Should().Be(rejected.Generation + 1);
    }

    private AccessToken CreateToken(string subject)
    {
        var expiresAt = _clock.UtcNow.AddMinutes(10);

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = "ultimateauth-test",
            Audience = "ultimateauth-client",

            Subject = new ClaimsIdentity(
            [
                new Claim(JwtRegisteredClaimNames.Sub, subject),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N")),
                new Claim("tenant", _tenant),
                new Claim("device_id", _deviceId)
            ]),

            IssuedAt = _clock.UtcNow.UtcDateTime,
            NotBefore = _clock.UtcNow.UtcDateTime,
            Expires = expiresAt.UtcDateTime,

            SigningCredentials = new SigningCredentials(_signingKey, SecurityAlgorithms.HmacSha256)
        };

        return new AccessToken
        {
            Token = new JsonWebTokenHandler().CreateToken(descriptor),
            Format = TokenFormat.Jwt,
            ExpiresAt = expiresAt
        };
    }

    private UAuthTokenSnapshot AuthenticateAlice()
    {
        _store.Replace(CreateToken(_alice));

        var snapshot = _store.Capture();

        _schedule.MarkAuthenticated(snapshot);

        return snapshot;
    }

    private AccessToken AuthenticateBobInOtherScope()
    {
        var token = CreateToken(_bob);

        _otherStore.Replace(token);

        return token;
    }

    private void ReturnRefreshToken(AccessToken token)
    {
        _transport
            .Setup(x => x.SendAsync(
                It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthTransportResult
            {
                Ok = true,
                Status = 204,
                RefreshOutcome = "rotated",
                AccessToken = $"Bearer {token.Token}",
                AccessTokenFormat = "jwt",
                AccessTokenHeaderFormat = "bearer",
                AccessTokenExpiresAt = token.ExpiresAt.ToString("O")
            });
    }

    private static string? ReadSubject(AccessToken? token)
    {
        if (token is null)
            return null;

        return new JsonWebToken(token.Token).Subject;
    }
}
