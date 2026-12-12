using AwesomeAssertions;
using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Blazor.Infrastructure;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Contracts;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.Options;
using Microsoft.JSInterop;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit.Client;

public sealed class UAuthRecoveringRequestClientTests
{
#pragma warning disable BL0016

    private const string Endpoint = "/auth/me/profile/update";
    private const string JsMethod = "uauth.postJson";

    private readonly Mock<IJSRuntime> _js = new();
    private readonly Mock<IUAuthClientBootstrapper> _bootstrapper = new();
    private readonly Mock<IUAuthRequestRecovery> _recovery = new();
    private readonly InMemoryUAuthTokenStore _store = new();

    public UAuthRecoveringRequestClientTests()
    {
        _bootstrapper
            .Setup(x => x.EnsureStartedAsync(
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        _recovery
            .Setup(x => x.PrepareAsync(
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
                new UAuthRequestPreparationResult(
                    _store.Capture()));

        _recovery
            .Setup(x => x.RecoverAsync(
                It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((UAuthTokenSnapshot?)null);
    }

    private UAuthRecoveringRequestClient CreateSut(
        bool reactive = true)
    {
        var options = Options.Create(new UAuthClientOptions
        {
            AutoRefresh = new UAuthClientAutoRefreshOptions
            {
                Reactive = reactive
            }
        });

        var raw = new UAuthRequestClient(
            _js.Object,
            _bootstrapper.Object,
            options,
            _store,
            Mock.Of<NavigationManager>());

        return new UAuthRecoveringRequestClient(
            raw,
            _recovery.Object,
            _store,
            options);
    }

    private static AccessToken Token(
        string value,
        DateTimeOffset? expiresAt = null)
        => new()
        {
            Token = value,
            Format = TokenFormat.Jwt,
            ExpiresAt = expiresAt ??
                DateTimeOffset.UtcNow.AddMinutes(10)
        };

    private static UAuthTransportResult Success()
        => new()
        {
            Ok = true,
            Status = 200
        };

    private static UAuthTransportResult Challenge()
        => new()
        {
            Ok = false,
            Status = 401,
            AuthRecovery = "challenge"
        };

    private void SetupResponse(UAuthTransportResult response)
    {
        _js.Setup(x => x.InvokeAsync<UAuthTransportResult>(
                JsMethod,
                It.IsAny<CancellationToken>(),
                It.IsAny<object?[]>()))
            .ReturnsAsync(response);
    }

    private void VerifyRequests(Times times)
    {
        _js.Verify(x => x.InvokeAsync<UAuthTransportResult>(
            JsMethod,
            It.IsAny<CancellationToken>(),
            It.IsAny<object?[]>()),
            times);
    }

    private void VerifyPreparation(Times times)
    {
        _recovery.Verify(x => x.PrepareAsync(
            It.IsAny<CancellationToken>()),
            times);
    }

    private void VerifyRecovery(Times times)
    {
        _recovery.Verify(x => x.RecoverAsync(
            It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            times);
    }

    private void SetupRotation(UAuthTokenSnapshot expected)
    {
        _recovery
            .Setup(x => x.RecoverAsync(
                expected,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
            {
                _store.TryRotate(
                    expected,
                    Token("new-token"))
                    .Should().BeTrue();

                return _store.Capture();
            });
    }

    private static T? ReadArgument<T>(
        object options,
        string name)
    {
        return (T?)options.GetType()
            .GetProperty(name)!
            .GetValue(options);
    }

    // --------------------------------------------------------
    // Request classification
    // --------------------------------------------------------

    [Theory]
    [InlineData(200)]
    [InlineData(401)]
    [InlineData(429)]
    public async Task Anonymous_Request_Should_Bypass_Recovery(
        int status)
    {
        var response = new UAuthTransportResult
        {
            Ok = status == 200,
            Status = status,
            AuthRecovery = status == 401
                ? "challenge"
                : null
        };

        SetupResponse(response);

        var result = await CreateSut().SendJsonAsync(
            "/auth/users/create",
            new { Name = "User" },
            UAuthRequestAuthentication.None,
            TestContext.Current.CancellationToken);

        result.Should().BeSameAs(response);

        VerifyPreparation(Times.Never());
        VerifyRecovery(Times.Never());
        VerifyRequests(Times.Once());
    }

    [Fact]
    public async Task Legacy_Json_Overload_Should_Bypass_Recovery()
    {
        var challenge = Challenge();

        SetupResponse(challenge);

        var result = await CreateSut().SendJsonAsync(
            Endpoint,
            new { DisplayName = "Updated" },
            TestContext.Current.CancellationToken);

        result.Should().BeSameAs(challenge);

        VerifyPreparation(Times.Never());
        VerifyRecovery(Times.Never());
        VerifyRequests(Times.Once());
    }

    [Fact]
    public async Task Authenticated_Success_Should_Not_Recover()
    {
        _store.Replace(Token("old-token"));

        var response = Success();

        SetupResponse(response);

        var result = await CreateSut().SendJsonAsync(
            Endpoint,
            null,
            UAuthRequestAuthentication.Recoverable,
            TestContext.Current.CancellationToken);

        result.Should().BeSameAs(response);

        VerifyPreparation(Times.Once());
        VerifyRecovery(Times.Never());
        VerifyRequests(Times.Once());
    }

    [Theory]
    [InlineData(400)]
    [InlineData(401)]
    [InlineData(403)]
    [InlineData(404)]
    [InlineData(409)]
    [InlineData(429)]
    [InlineData(500)]
    public async Task NonChallenge_Response_Should_Not_Recover(
        int status)
    {
        _store.Replace(Token("old-token"));

        var response = new UAuthTransportResult
        {
            Ok = false,
            Status = status
        };

        SetupResponse(response);

        var result = await CreateSut().SendJsonAsync(
            Endpoint,
            null,
            UAuthRequestAuthentication.Recoverable,
            TestContext.Current.CancellationToken);

        result.Should().BeSameAs(response);

        VerifyPreparation(Times.Once());
        VerifyRecovery(Times.Never());
        VerifyRequests(Times.Once());
    }

    [Fact]
    public async Task Reactive_Disabled_Should_Not_Recover()
    {
        _store.Replace(Token("old-token"));

        var challenge = Challenge();

        SetupResponse(challenge);

        var result = await CreateSut(
            reactive: false).SendJsonAsync(
                Endpoint,
                null,
                UAuthRequestAuthentication.Recoverable,
                TestContext.Current.CancellationToken);

        result.Should().BeSameAs(challenge);

        VerifyPreparation(Times.Once());
        VerifyRecovery(Times.Never());
        VerifyRequests(Times.Once());
    }

    // --------------------------------------------------------
    // Reactive recovery and replay
    // --------------------------------------------------------

    [Fact]
    public async Task Challenge_Should_Replay_Once_With_New_Token()
    {
        _store.Replace(Token("old-token"));

        var expected = _store.Capture();

        SetupRotation(expected);

        var arguments = new List<object>();
        var responses = new Queue<UAuthTransportResult>(
            new[] { Challenge(), Success() });

        _js.Setup(x => x.InvokeAsync<UAuthTransportResult>(
                JsMethod,
                It.IsAny<CancellationToken>(),
                It.IsAny<object?[]>()))
            .Returns<string, CancellationToken, object?[]>(
                (_, _, args) =>
                {
                    arguments.Add(args[0]!);

                    return new ValueTask<UAuthTransportResult>(
                        responses.Dequeue());
                });

        var payload = new
        {
            DisplayName = "Updated"
        };

        var result = await CreateSut().SendJsonAsync(
            Endpoint,
            payload,
            UAuthRequestAuthentication.Recoverable,
            TestContext.Current.CancellationToken);

        result.Ok.Should().BeTrue();

        arguments.Should().HaveCount(2);

        ReadArgument<string>(arguments[0], "accessToken")
            .Should().Be("old-token");

        ReadArgument<string>(arguments[1], "accessToken")
            .Should().Be("new-token");

        foreach (var argument in arguments)
        {
            ReadArgument<string>(argument, "url")
                .Should().Be(Endpoint);

            ReadArgument<object>(argument, "payload")
                .Should().BeSameAs(payload);
        }

        _recovery.Verify(x => x.RecoverAsync(
            expected,
            It.IsAny<CancellationToken>()),
            Times.Once);

        VerifyPreparation(Times.Once());
        VerifyRequests(Times.Exactly(2));
    }

    [Fact]
    public async Task Second_Challenge_Should_Not_Create_Retry_Loop()
    {
        _store.Replace(Token("old-token"));

        SetupRotation(_store.Capture());

        var challenge = Challenge();

        SetupResponse(challenge);

        var result = await CreateSut().SendJsonAsync(
            Endpoint,
            null,
            UAuthRequestAuthentication.Recoverable,
            TestContext.Current.CancellationToken);

        result.Should().BeSameAs(challenge);

        VerifyPreparation(Times.Once());
        VerifyRecovery(Times.Once());
        VerifyRequests(Times.Exactly(2));
    }

    [Fact]
    public async Task Failed_Recovery_Should_Return_Original_Response()
    {
        _store.Replace(Token("old-token"));

        var challenge = Challenge();

        SetupResponse(challenge);

        var result = await CreateSut().SendJsonAsync(
            Endpoint,
            null,
            UAuthRequestAuthentication.Recoverable,
            TestContext.Current.CancellationToken);

        result.Should().BeSameAs(challenge);

        VerifyRecovery(Times.Once());
        VerifyRequests(Times.Once());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Same_Token_Should_Not_Be_Replayed(
        bool rotateGeneration)
    {
        _store.Replace(Token("old-token"));

        var expected = _store.Capture();
        var challenge = Challenge();

        SetupResponse(challenge);

        _recovery
            .Setup(x => x.RecoverAsync(
                expected,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
            {
                if (rotateGeneration)
                {
                    _store.TryRotate(
                        expected,
                        Token("old-token"))
                        .Should().BeTrue();
                }

                return _store.Capture();
            });

        var result = await CreateSut().SendJsonAsync(
            Endpoint,
            null,
            UAuthRequestAuthentication.Recoverable,
            TestContext.Current.CancellationToken);

        result.Should().BeSameAs(challenge);

        VerifyRecovery(Times.Once());
        VerifyRequests(Times.Once());
    }

    // --------------------------------------------------------
    // Proactive preparation
    // --------------------------------------------------------

    [Fact]
    public async Task Preparation_Should_Use_Rotated_Token()
    {
        _store.Replace(Token("old-token"));

        var expected = _store.Capture();

        _recovery
            .Setup(x => x.PrepareAsync(
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
            {
                _store.TryRotate(
                    expected,
                    Token("new-token"))
                    .Should().BeTrue();

                return new UAuthRequestPreparationResult(
                    _store.Capture());
            });

        object? captured = null;

        _js.Setup(x => x.InvokeAsync<UAuthTransportResult>(
                JsMethod,
                It.IsAny<CancellationToken>(),
                It.IsAny<object?[]>()))
            .Callback<string, CancellationToken, object?[]>(
                (_, _, args) => captured = args[0])
            .ReturnsAsync(Success());

        var result = await CreateSut().SendJsonAsync(
            Endpoint,
            null,
            UAuthRequestAuthentication.Recoverable,
            TestContext.Current.CancellationToken);

        result.Ok.Should().BeTrue();

        captured.Should().NotBeNull();

        ReadArgument<string>(captured!, "accessToken")
            .Should().Be("new-token");

        VerifyPreparation(Times.Once());
        VerifyRecovery(Times.Never());
        VerifyRequests(Times.Once());
    }

    [Theory]
    [InlineData(401, 401)]
    [InlineData(429, 429)]
    [InlineData(503, 503)]
    [InlineData(0, 401)]
    public async Task Preparation_Failure_Should_Prevent_Request(
        int status,
        int expectedStatus)
    {
        _recovery
            .Setup(x => x.PrepareAsync(
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthRequestPreparationResult(
                _store.Capture(),
                new RefreshResult
                {
                    IsSuccess = false,
                    Status = status,
                    RetryAfter = TimeSpan.FromSeconds(30)
                }));

        var result = await CreateSut().SendJsonAsync(
            Endpoint,
            null,
            UAuthRequestAuthentication.Recoverable,
            TestContext.Current.CancellationToken);

        result.Ok.Should().BeFalse();
        result.Status.Should().Be(expectedStatus);
        result.RetryAfter.Should().Be("30");

        VerifyPreparation(Times.Once());
        VerifyRecovery(Times.Never());
        VerifyRequests(Times.Never());

        _bootstrapper.Verify(x => x.EnsureStartedAsync(
            It.IsAny<CancellationToken>()),
            Times.Never);
    }

    // --------------------------------------------------------
    // Authentication lifecycle
    // --------------------------------------------------------

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Authentication_Changed_During_Request_Should_Not_Recover(
        bool loginAsAnotherUser)
    {
        _store.Replace(Token("old-token"));

        var challenge = Challenge();

        _js.Setup(x => x.InvokeAsync<UAuthTransportResult>(
                JsMethod,
                It.IsAny<CancellationToken>(),
                It.IsAny<object?[]>()))
            .Returns(() =>
            {
                if (loginAsAnotherUser)
                    _store.Replace(Token("another-user-token"));
                else
                    _store.Clear();

                return new ValueTask<UAuthTransportResult>(
                    challenge);
            });

        var result = await CreateSut().SendJsonAsync(
            Endpoint,
            null,
            UAuthRequestAuthentication.Recoverable,
            TestContext.Current.CancellationToken);

        result.Should().BeSameAs(challenge);

        VerifyRecovery(Times.Never());
        VerifyRequests(Times.Once());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Authentication_Changed_During_Recovery_Should_Not_Replay(
        bool loginAsAnotherUser)
    {
        _store.Replace(Token("old-token"));

        var expected = _store.Capture();
        var challenge = Challenge();

        SetupResponse(challenge);

        _recovery
            .Setup(x => x.RecoverAsync(
                expected,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
            {
                _store.TryRotate(
                    expected,
                    Token("new-token"))
                    .Should().BeTrue();

                var refreshed = _store.Capture();

                if (loginAsAnotherUser)
                    _store.Replace(Token("another-user-token"));
                else
                    _store.Clear();

                return refreshed;
            });

        var result = await CreateSut().SendJsonAsync(
            Endpoint,
            null,
            UAuthRequestAuthentication.Recoverable,
            TestContext.Current.CancellationToken);

        result.Should().BeSameAs(challenge);

        VerifyRecovery(Times.Once());
        VerifyRequests(Times.Once());
    }

    [Fact]
    public async Task Expired_Recovered_Token_Should_Not_Be_Replayed()
    {
        _store.Replace(Token("old-token"));

        var expected = _store.Capture();
        var challenge = Challenge();

        SetupResponse(challenge);

        _recovery
            .Setup(x => x.RecoverAsync(
                expected,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
            {
                _store.TryRotate(
                    expected,
                    Token(
                        "expired-token",
                        DateTimeOffset.UtcNow.AddMinutes(-1)))
                    .Should().BeTrue();

                return _store.Capture();
            });

        var result = await CreateSut().SendJsonAsync(
            Endpoint,
            null,
            UAuthRequestAuthentication.Recoverable,
            TestContext.Current.CancellationToken);

        result.Should().BeSameAs(challenge);

        VerifyRecovery(Times.Once());
        VerifyRequests(Times.Once());
    }

    [Fact]
    public async Task Token_Changed_During_Replay_Bootstrap_Should_Not_Send_Stale_Token()
    {
        _store.Replace(Token("old-token"));

        var expected = _store.Capture();

        SetupRotation(expected);

        var challenge = Challenge();

        SetupResponse(challenge);

        _bootstrapper
            .SetupSequence(x => x.EnsureStartedAsync(
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask)
            .Returns(() =>
            {
                var current = _store.Capture();

                _store.TryRotate(
                    current,
                    Token(
                        "expired-token",
                        DateTimeOffset.UtcNow.AddMinutes(-1)))
                    .Should().BeTrue();

                return Task.CompletedTask;
            });

        var result = await CreateSut().SendJsonAsync(
            Endpoint,
            null,
            UAuthRequestAuthentication.Recoverable,
            TestContext.Current.CancellationToken);

        result.Should().BeSameAs(challenge);

        VerifyRecovery(Times.Once());
        VerifyRequests(Times.Once());
    }

    // --------------------------------------------------------
    // Cancellation
    // --------------------------------------------------------

    [Fact]
    public async Task Cancelled_Request_Should_Not_Prepare_Or_Send()
    {
        using var cts = new CancellationTokenSource();

        cts.Cancel();

        Func<Task> act = () => CreateSut().SendJsonAsync(
            Endpoint,
            null,
            UAuthRequestAuthentication.Recoverable,
            cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        VerifyPreparation(Times.Never());
        VerifyRecovery(Times.Never());
        VerifyRequests(Times.Never());
    }

    [Fact]
    public async Task Cancellation_During_Recovery_Should_Prevent_Replay()
    {
        using var cts = new CancellationTokenSource();

        _store.Replace(Token("old-token"));

        var expected = _store.Capture();

        SetupResponse(Challenge());

        _recovery
            .Setup(x => x.RecoverAsync(
                expected,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
            {
                _store.TryRotate(
                    expected,
                    Token("new-token"))
                    .Should().BeTrue();

                cts.Cancel();

                return _store.Capture();
            });

        Func<Task> act = () => CreateSut().SendJsonAsync(
            Endpoint,
            null,
            UAuthRequestAuthentication.Recoverable,
            cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        VerifyRecovery(Times.Once());
        VerifyRequests(Times.Once());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Authentication_Changed_During_Replay_Bootstrap_Should_Not_Replay(
    bool loginAsAnotherUser)
    {
        _store.Replace(Token("old-token"));

        var expected = _store.Capture();

        SetupRotation(expected);

        var challenge = Challenge();

        SetupResponse(challenge);

        _bootstrapper
            .SetupSequence(x => x.EnsureStartedAsync(
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask)
            .Returns(() =>
            {
                if (loginAsAnotherUser)
                {
                    _store.Replace(Token("another-user-token"));
                }
                else
                {
                    _store.Clear();
                }

                return Task.CompletedTask;
            });

        var result = await CreateSut().SendJsonAsync(
            Endpoint,
            new { DisplayName = "Updated" },
            UAuthRequestAuthentication.Recoverable,
            TestContext.Current.CancellationToken);

        result.Should().BeSameAs(challenge);

        VerifyPreparation(Times.Once());
        VerifyRecovery(Times.Once());
        VerifyRequests(Times.Once());

        if (loginAsAnotherUser)
        {
            _store.Read()!.Token.Should().Be("another-user-token");
        }
        else
        {
            _store.Read().Should().BeNull();
        }
    }

#pragma warning restore BL0016
}
