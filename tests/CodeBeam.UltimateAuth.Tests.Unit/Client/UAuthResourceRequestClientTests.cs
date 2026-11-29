using AwesomeAssertions;
using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Blazor.Infrastructure;
using CodeBeam.UltimateAuth.Client.Errors;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Contracts;
using Microsoft.Extensions.Options;
using Microsoft.JSInterop;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class UAuthResourceRequestClientTests
{

#pragma warning disable BL0016

    private readonly Mock<IJSRuntime> _js = new();
    private readonly Mock<IUAuthClientBootstrapper> _bootstrapper = new();
    private readonly Mock<IUAuthRequestRecovery> _requestRecovery = new();
    private readonly InMemoryUAuthTokenStore _tokenStore = new();

    private const string ResourceEndpoint = "/api/products";
    private const string ResourceRequest = "uauth.resourceRequest";

    public UAuthResourceRequestClientTests()
    {
        _bootstrapper
            .Setup(x => x.EnsureStartedAsync(
                It.IsAny<CancellationToken>()))
            .Returns(Task.CompletedTask);

        _requestRecovery
            .Setup(x => x.PrepareAsync(
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
                new UAuthRequestPreparationResult(
                    _tokenStore.Capture()));

        _requestRecovery
            .Setup(x => x.RecoverAsync(
                It.IsAny<UAuthTokenSnapshot>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((UAuthTokenSnapshot?)null);
    }

    private UAuthResourceRequestClient CreateClient(
        string? baseAddress = "https://localhost:6120",
        UAuthResourceCredentialsMode credentials =
            UAuthResourceCredentialsMode.Auto,
        bool reactive = true)
    {
        var options = Options.Create(new UAuthClientOptions
        {
            Resource = new UAuthClientResourceOptions
            {
                BaseAddress = baseAddress,
                Credentials = credentials
            },
            AutoRefresh = new UAuthClientAutoRefreshOptions
            {
                Reactive = reactive
            }
        });

        return new UAuthResourceRequestClient(
            _js.Object,
            _bootstrapper.Object,
            _tokenStore,
            _requestRecovery.Object,
            options);
    }

    private static AccessToken Token(string value)
        => new()
        {
            Token = value,
            Format = TokenFormat.Jwt,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10)
        };

    private static UAuthResourceTransportResult Success(
        int status = 200)
        => new()
        {
            Ok = true,
            Status = status
        };

    private static UAuthResourceTransportResult Challenge()
        => new()
        {
            Ok = false,
            Status = 401,
            AuthRecovery = "challenge"
        };

    private void SetupResponse(
        UAuthResourceTransportResult? response)
    {
        _js.Setup(x => x.InvokeAsync<UAuthResourceTransportResult>(
                ResourceRequest,
                It.IsAny<CancellationToken>(),
                It.IsAny<object?[]>()))
            .ReturnsAsync(response!);
    }

    private void VerifyRequests(Times times)
    {
        _js.Verify(x => x.InvokeAsync<UAuthResourceTransportResult>(
            ResourceRequest,
            It.IsAny<CancellationToken>(),
            It.IsAny<object?[]>()),
            times);
    }

    private void VerifyRecovery(Times times)
    {
        _requestRecovery.Verify(x => x.RecoverAsync(
            It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            times);
    }

    private static T? ReadArgument<T>(
        object options,
        string name)
    {
        return (T?)options.GetType()
            .GetProperty(name)!
            .GetValue(options);
    }

    // ------------------------------------------------------------
    // Bootstrap and transport
    // ------------------------------------------------------------

    [Fact]
    public async Task Send_Should_Ensure_Bootstrap_Before_JS_Request()
    {
        var bootstrapCompleted = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);

        _bootstrapper
            .Setup(x => x.EnsureStartedAsync(
                It.IsAny<CancellationToken>()))
            .Returns(bootstrapCompleted.Task);

        SetupResponse(Success());

        var client = CreateClient();

        var task = client.SendAsync(
            "GET",
            ResourceEndpoint,
            ct: TestContext.Current.CancellationToken);

        _bootstrapper.Verify(x => x.EnsureStartedAsync(
            It.IsAny<CancellationToken>()),
            Times.Once);

        VerifyRequests(Times.Never());

        task.IsCompleted.Should().BeFalse();

        bootstrapCompleted.SetResult();

        await task;

        VerifyRequests(Times.Once());
    }

    [Fact]
    public async Task Send_Should_Pass_Correct_Arguments_To_JS()
    {
        object? capturedOptions = null;

        _tokenStore.Replace(Token("access-token"));

        _js.Setup(x => x.InvokeAsync<UAuthResourceTransportResult>(
                ResourceRequest,
                It.IsAny<CancellationToken>(),
                It.IsAny<object?[]>()))
            .Callback<string, CancellationToken, object?[]>(
                (_, _, args) => capturedOptions = args[0])
            .ReturnsAsync(Success(201));

        var payload = new { Name = "Product" };

        var client = CreateClient(
            "https://localhost:6120",
            UAuthResourceCredentialsMode.Include);

        await client.SendAsync(
            "POST",
            ResourceEndpoint,
            payload,
            ct: TestContext.Current.CancellationToken);

        capturedOptions.Should().NotBeNull();

        ReadArgument<string>(capturedOptions!, "url")
            .Should().Be(ResourceEndpoint);

        ReadArgument<string>(capturedOptions!, "method")
            .Should().Be("POST");

        ReadArgument<string>(capturedOptions!, "baseAddress")
            .Should().Be("https://localhost:6120");

        ReadArgument<string>(capturedOptions!, "credentials")
            .Should().Be("Include");

        ReadArgument<object>(capturedOptions!, "payload")
            .Should().BeSameAs(payload);

        ReadArgument<string>(capturedOptions!, "accessToken")
            .Should().Be("access-token");

        var requestId = ReadArgument<string>(
            capturedOptions!, "requestId");

        requestId.Should().NotBeNullOrWhiteSpace();

        Guid.TryParseExact(requestId, "N", out _)
            .Should().BeTrue();
    }

    [Fact]
    public async Task Send_Should_Return_Success_Response()
    {
        var response = new UAuthResourceTransportResult
        {
            Ok = true,
            Status = 200,
            Body = """{"id":1}""",
            ContentType = "application/json"
        };

        SetupResponse(response);

        var result = await CreateClient().SendAsync(
            "GET",
            "/api/products/1",
            ct: TestContext.Current.CancellationToken);

        result.Should().BeSameAs(response);

        VerifyRequests(Times.Once());
        VerifyRecovery(Times.Never());
    }

    [Theory]
    [InlineData(400)]
    [InlineData(401)]
    [InlineData(403)]
    [InlineData(404)]
    [InlineData(409)]
    [InlineData(429)]
    [InlineData(500)]
    public async Task Send_Should_Return_Http_Error_Without_Recovery(
        int status)
    {
        var response = new UAuthResourceTransportResult
        {
            Ok = false,
            Status = status
        };

        SetupResponse(response);

        var result = await CreateClient().SendAsync(
            "GET",
            ResourceEndpoint,
            ct: TestContext.Current.CancellationToken);

        result.Should().BeSameAs(response);
        result.Status.Should().Be(status);
        result.Ok.Should().BeFalse();

        VerifyRequests(Times.Once());
        VerifyRecovery(Times.Never());
    }

    [Fact]
    public async Task Send_Should_Throw_When_JS_Returns_Null()
    {
        SetupResponse(null);

        var client = CreateClient();

        Func<Task> act = () => client.SendAsync(
            "GET",
            ResourceEndpoint,
            ct: TestContext.Current.CancellationToken);

        await act.Should()
            .ThrowAsync<UAuthProtocolException>();

        VerifyRecovery(Times.Never());
    }

    [Fact]
    public async Task Send_Should_Throw_On_Network_Error()
    {
        SetupResponse(new UAuthResourceTransportResult
        {
            Ok = false,
            Status = 0
        });

        var client = CreateClient();

        Func<Task> act = () => client.SendAsync(
            "GET",
            ResourceEndpoint,
            ct: TestContext.Current.CancellationToken);

        await act.Should()
            .ThrowAsync<UAuthTransportException>();

        VerifyRecovery(Times.Never());
    }

    [Fact]
    public async Task Send_Should_Generate_Unique_RequestIds()
    {
        var requestIds = new List<string>();

        _js.Setup(x => x.InvokeAsync<UAuthResourceTransportResult>(
                ResourceRequest,
                It.IsAny<CancellationToken>(),
                It.IsAny<object?[]>()))
            .Callback<string, CancellationToken, object?[]>(
                (_, _, args) =>
                {
                    requestIds.Add(
                        ReadArgument<string>(
                            args[0]!, "requestId")!);
                })
            .ReturnsAsync(Success());

        var client = CreateClient();
        var ct = TestContext.Current.CancellationToken;

        await client.SendAsync(
            "GET", "/api/products/1", ct: ct);

        await client.SendAsync(
            "GET", "/api/products/2", ct: ct);

        requestIds.Should().HaveCount(2);
        requestIds.Distinct().Should().HaveCount(2);
        requestIds.All(id => Guid.TryParseExact(id, "N", out _)).Should().BeTrue();
    }

    // ------------------------------------------------------------
    // Cancellation
    // ------------------------------------------------------------

    [Fact]
    public async Task Send_Should_Not_Bootstrap_When_Already_Cancelled()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var client = CreateClient();

        Func<Task> act = () => client.SendAsync(
            "GET",
            ResourceEndpoint,
            ct: cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        _requestRecovery.Verify(x => x.PrepareAsync(
            It.IsAny<CancellationToken>()),
            Times.Never);

        _bootstrapper.Verify(x => x.EnsureStartedAsync(
            It.IsAny<CancellationToken>()),
            Times.Never);

        VerifyRequests(Times.Never());
    }

    [Fact]
    public async Task Send_Should_Not_Invoke_JS_When_Cancelled_During_Bootstrap()
    {
        var bootstrapCompleted = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);

        _bootstrapper
            .Setup(x => x.EnsureStartedAsync(
                It.IsAny<CancellationToken>()))
            .Returns(bootstrapCompleted.Task);

        using var cts = new CancellationTokenSource();

        var client = CreateClient();

        var task = client.SendAsync(
            "GET",
            ResourceEndpoint,
            ct: cts.Token);

        _bootstrapper.Verify(x => x.EnsureStartedAsync(
            It.IsAny<CancellationToken>()),
            Times.Once);

        cts.Cancel();

        bootstrapCompleted.SetResult();

        Func<Task> act = () => task;

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        VerifyRequests(Times.Never());
    }

    [Fact]
    public async Task Send_Should_Propagate_JS_Cancellation()
    {
        using var cts = new CancellationTokenSource();

        _js.Setup(x => x.InvokeAsync<UAuthResourceTransportResult>(
                ResourceRequest,
                cts.Token,
                It.IsAny<object?[]>()))
            .Returns<string, CancellationToken, object?[]>(
                (_, ct, _) =>
                {
                    cts.Cancel();

                    return new ValueTask<UAuthResourceTransportResult>(
                        Task.FromCanceled<UAuthResourceTransportResult>(
                            ct));
                });

        var client = CreateClient();

        Func<Task> act = () => client.SendAsync(
            "GET",
            ResourceEndpoint,
            ct: cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        VerifyRequests(Times.Once());
        VerifyRecovery(Times.Never());
    }

    // ------------------------------------------------------------
    // Request preparation / proactive refresh
    // ------------------------------------------------------------

    [Fact]
    public async Task Send_Should_Wait_For_Preparation_Before_Bootstrap()
    {
        var preparationCompleted =
            new TaskCompletionSource<UAuthRequestPreparationResult>(
                TaskCreationOptions.RunContinuationsAsynchronously);

        _requestRecovery
            .Setup(x => x.PrepareAsync(
                It.IsAny<CancellationToken>()))
            .Returns(preparationCompleted.Task);

        SetupResponse(Success());

        var client = CreateClient();

        var task = client.SendAsync(
            "GET",
            ResourceEndpoint,
            ct: TestContext.Current.CancellationToken);

        task.IsCompleted.Should().BeFalse();

        _bootstrapper.Verify(x => x.EnsureStartedAsync(
            It.IsAny<CancellationToken>()),
            Times.Never);

        VerifyRequests(Times.Never());

        preparationCompleted.SetResult(
            new UAuthRequestPreparationResult(
                _tokenStore.Capture()));

        await task;

        _bootstrapper.Verify(x => x.EnsureStartedAsync(
            It.IsAny<CancellationToken>()),
            Times.Once);

        VerifyRequests(Times.Once());
    }

    [Fact]
    public async Task Send_Should_Use_Token_Rotated_During_Preparation()
    {
        _tokenStore.Replace(Token("old-token"));

        var expected = _tokenStore.Capture();

        _requestRecovery
            .Setup(x => x.PrepareAsync(
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
            {
                _tokenStore.TryRotate(
                    expected,
                    Token("proactive-token"))
                    .Should().BeTrue();

                return new UAuthRequestPreparationResult(
                    _tokenStore.Capture());
            });

        object? capturedOptions = null;

        _js.Setup(x => x.InvokeAsync<UAuthResourceTransportResult>(
                ResourceRequest,
                It.IsAny<CancellationToken>(),
                It.IsAny<object?[]>()))
            .Callback<string, CancellationToken, object?[]>(
                (_, _, args) => capturedOptions = args[0])
            .ReturnsAsync(Success());

        var result = await CreateClient().SendAsync(
            "GET",
            ResourceEndpoint,
            ct: TestContext.Current.CancellationToken);

        result.Ok.Should().BeTrue();

        capturedOptions.Should().NotBeNull();

        ReadArgument<string>(capturedOptions!, "accessToken")
            .Should().Be("proactive-token");

        VerifyRequests(Times.Once());
        VerifyRecovery(Times.Never());
    }

    [Theory]
    [InlineData(401, 401)]
    [InlineData(429, 429)]
    [InlineData(503, 503)]
    [InlineData(0, 401)]
    public async Task Send_Should_Return_Preparation_Failure_Without_JS(
        int refreshStatus,
        int expectedStatus)
    {
        _requestRecovery
            .Setup(x => x.PrepareAsync(
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
                new UAuthRequestPreparationResult(
                    _tokenStore.Capture(),
                    new RefreshResult
                    {
                        IsSuccess = false,
                        Status = refreshStatus,
                        RetryAfter = refreshStatus == 429
                            ? TimeSpan.FromSeconds(30)
                            : null
                    }));

        var result = await CreateClient().SendAsync(
            "GET",
            ResourceEndpoint,
            ct: TestContext.Current.CancellationToken);

        result.Ok.Should().BeFalse();
        result.Status.Should().Be(expectedStatus);

        if (refreshStatus == 429)
        {
            result.RetryAfter.Should().Be("30");
        }

        _bootstrapper.Verify(x => x.EnsureStartedAsync(
            It.IsAny<CancellationToken>()),
            Times.Never);

        VerifyRequests(Times.Never());
        VerifyRecovery(Times.Never());
    }

    // ------------------------------------------------------------
    // Reactive refresh and replay
    // ------------------------------------------------------------

    [Theory]
    [InlineData("GET")]
    [InlineData("POST")]
    [InlineData("PUT")]
    [InlineData("PATCH")]
    [InlineData("DELETE")]
    public async Task Send_Should_Replay_Once_After_Successful_Recovery(
        string method)
    {
        _tokenStore.Replace(Token("old-token"));

        var expected = _tokenStore.Capture();

        object? payload = method == "GET"
            ? null
            : new { Name = "Product" };

        var requests = new List<object>();

        var challenge = Challenge();
        var success = Success();

        _js.Setup(x => x.InvokeAsync<UAuthResourceTransportResult>(
                ResourceRequest,
                It.IsAny<CancellationToken>(),
                It.IsAny<object?[]>()))
            .Returns<string, CancellationToken, object?[]>(
                (_, _, args) =>
                {
                    requests.Add(args[0]!);

                    return new ValueTask<UAuthResourceTransportResult>(
                        requests.Count == 1
                            ? challenge
                            : success);
                });

        _requestRecovery
            .Setup(x => x.RecoverAsync(
                expected,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
            {
                _tokenStore.TryRotate(
                    expected,
                    Token("new-token"))
                    .Should().BeTrue();

                return _tokenStore.Capture();
            });

        var result = await CreateClient().SendAsync(
            method,
            ResourceEndpoint,
            payload,
            ct: TestContext.Current.CancellationToken);

        result.Should().BeSameAs(success);

        requests.Should().HaveCount(2);

        ReadArgument<string>(requests[0], "accessToken")
            .Should().Be("old-token");

        ReadArgument<string>(requests[1], "accessToken")
            .Should().Be("new-token");

        foreach (var request in requests)
        {
            ReadArgument<string>(request, "method")
                .Should().Be(method);

            ReadArgument<string>(request, "url")
                .Should().Be(ResourceEndpoint);

            if (payload is null)
            {
                ReadArgument<object>(request, "payload")
                    .Should().BeNull();
            }
            else
            {
                ReadArgument<object>(request, "payload")
                    .Should().BeSameAs(payload);
            }
        }

        ReadArgument<string>(requests[0], "requestId")
            .Should().NotBe(
                ReadArgument<string>(requests[1], "requestId"));

        VerifyRequests(Times.Exactly(2));

        _requestRecovery.Verify(x => x.RecoverAsync(
            expected,
            It.IsAny<CancellationToken>()),
            Times.Once);

        _requestRecovery.Verify(x => x.PrepareAsync(
            It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task Send_Should_Not_Recover_When_Reactive_Is_Disabled()
    {
        _tokenStore.Replace(Token("old-token"));

        var challenge = Challenge();

        SetupResponse(challenge);

        var result = await CreateClient(reactive: false)
            .SendAsync(
                "GET",
                ResourceEndpoint,
                ct: TestContext.Current.CancellationToken);

        result.Should().BeSameAs(challenge);

        VerifyRequests(Times.Once());
        VerifyRecovery(Times.Never());
    }

    [Fact]
    public async Task Send_Should_Return_Original_401_When_Recovery_Fails()
    {
        _tokenStore.Replace(Token("old-token"));

        var challenge = Challenge();

        SetupResponse(challenge);

        var result = await CreateClient().SendAsync(
            "GET",
            ResourceEndpoint,
            ct: TestContext.Current.CancellationToken);

        result.Should().BeSameAs(challenge);

        VerifyRequests(Times.Once());
        VerifyRecovery(Times.Once());
    }

    [Fact]
    public async Task Send_Should_Not_Retry_Again_When_Replay_Returns_401()
    {
        _tokenStore.Replace(Token("old-token"));

        var expected = _tokenStore.Capture();

        var firstChallenge = Challenge();
        var secondChallenge = Challenge();

        _js.SetupSequence(x => x.InvokeAsync<UAuthResourceTransportResult>(
                ResourceRequest,
                It.IsAny<CancellationToken>(),
                It.IsAny<object?[]>()))
            .ReturnsAsync(firstChallenge)
            .ReturnsAsync(secondChallenge);

        _requestRecovery
            .Setup(x => x.RecoverAsync(
                expected,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
            {
                _tokenStore.TryRotate(
                    expected,
                    Token("new-token"))
                    .Should().BeTrue();

                return _tokenStore.Capture();
            });

        var result = await CreateClient().SendAsync(
            "GET",
            ResourceEndpoint,
            ct: TestContext.Current.CancellationToken);

        result.Should().BeSameAs(secondChallenge);

        VerifyRequests(Times.Exactly(2));
        VerifyRecovery(Times.Once());
    }

    // ------------------------------------------------------------
    // Authentication lifecycle safety
    // ------------------------------------------------------------

    [Fact]
    public async Task Send_Should_Not_Recover_When_Epoch_Changes_During_Request()
    {
        _tokenStore.Replace(Token("old-token"));

        var challenge = Challenge();

        _js.Setup(x => x.InvokeAsync<UAuthResourceTransportResult>(
                ResourceRequest,
                It.IsAny<CancellationToken>(),
                It.IsAny<object?[]>()))
            .Returns(() =>
            {
                _tokenStore.Replace(Token("another-user-token"));

                return new ValueTask<UAuthResourceTransportResult>(
                    challenge);
            });

        var result = await CreateClient().SendAsync(
            "GET",
            ResourceEndpoint,
            ct: TestContext.Current.CancellationToken);

        result.Should().BeSameAs(challenge);

        VerifyRequests(Times.Once());
        VerifyRecovery(Times.Never());

        _tokenStore.Read()!.Token
            .Should().Be("another-user-token");
    }

    [Fact]
    public async Task Send_Should_Not_Replay_When_Epoch_Changes_During_Recovery()
    {
        _tokenStore.Replace(Token("old-token"));

        var expected = _tokenStore.Capture();
        var challenge = Challenge();

        SetupResponse(challenge);

        _requestRecovery
            .Setup(x => x.RecoverAsync(
                expected,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
            {
                _tokenStore.Replace(Token("another-user-token"));

                return _tokenStore.Capture();
            });

        var result = await CreateClient().SendAsync(
            "POST",
            ResourceEndpoint,
            new { Name = "Product" },
            ct: TestContext.Current.CancellationToken);

        result.Should().BeSameAs(challenge);

        VerifyRequests(Times.Once());
        VerifyRecovery(Times.Once());

        _tokenStore.Read()!.Token
            .Should().Be("another-user-token");
    }

    [Fact]
    public async Task Send_Should_Not_Replay_When_Recovered_Token_Is_Expired()
    {
        _tokenStore.Replace(Token("old-token"));

        var expected = _tokenStore.Capture();
        var challenge = Challenge();

        SetupResponse(challenge);

        _requestRecovery
            .Setup(x => x.RecoverAsync(
                expected,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
            {
                _tokenStore.TryRotate(
                    expected,
                    new AccessToken
                    {
                        Token = "expired-token",
                        Format = TokenFormat.Jwt,
                        ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1)
                    })
                    .Should().BeTrue();

                return _tokenStore.Capture();
            });

        var result = await CreateClient().SendAsync(
            "GET",
            ResourceEndpoint,
            ct: TestContext.Current.CancellationToken);

        result.Should().BeSameAs(challenge);

        VerifyRequests(Times.Once());
        VerifyRecovery(Times.Once());
    }

    [Fact]
    public async Task Send_Should_Not_Replay_When_Cancelled_During_Recovery()
    {
        using var cts = new CancellationTokenSource();

        _tokenStore.Replace(Token("old-token"));

        var expected = _tokenStore.Capture();

        SetupResponse(Challenge());

        _requestRecovery
            .Setup(x => x.RecoverAsync(
                expected,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
            {
                _tokenStore.TryRotate(
                    expected,
                    Token("new-token"))
                    .Should().BeTrue();

                cts.Cancel();

                return _tokenStore.Capture();
            });

        var client = CreateClient();

        Func<Task> act = () => client.SendAsync(
            "GET",
            ResourceEndpoint,
            ct: cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        VerifyRequests(Times.Once());
        VerifyRecovery(Times.Once());
    }

    [Fact]
    public async Task Send_Should_Recover_Actual_Sent_Token_When_Rotated_During_Bootstrap()
    {
        _tokenStore.Replace(Token("old-token"));

        var original = _tokenStore.Capture();

        var bootstrapCompletion = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously);

        _bootstrapper
            .Setup(x => x.EnsureStartedAsync(
                It.IsAny<CancellationToken>()))
            .Returns(bootstrapCompletion.Task);

        var sentTokens = new List<string?>();

        _js.Setup(x => x.InvokeAsync<UAuthResourceTransportResult>(
                ResourceRequest,
                It.IsAny<CancellationToken>(),
                It.IsAny<object?[]>()))
            .Returns<string, CancellationToken, object?[]>(
                (_, _, args) =>
                {
                    sentTokens.Add(
                        ReadArgument<string>(
                            args[0]!, "accessToken"));

                    return new ValueTask<UAuthResourceTransportResult>(
                        Challenge());
                });

        var client = CreateClient();

        var operation = client.SendAsync(
            "GET",
            ResourceEndpoint,
            ct: TestContext.Current.CancellationToken);

        _tokenStore.TryRotate(
            original,
            Token("new-token")).Should().BeTrue();

        var actualSentSnapshot = _tokenStore.Capture();

        // Simulate recovery of the older token. This must not
        // accidentally authorize replaying the already rejected token.
        _requestRecovery
            .Setup(x => x.RecoverAsync(
                original,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(actualSentSnapshot);

        bootstrapCompletion.SetResult();

        var result = await operation;

        result.Status.Should().Be(401);

        // The server rejected new-token. Returning the same token
        // from recovery must not cause an identical second request.
        sentTokens.Should().ContainSingle();
        sentTokens[0].Should().Be("new-token");

        _requestRecovery.Verify(x => x.RecoverAsync(
            actualSentSnapshot,
            It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task Send_Should_Not_Replay_When_Recovery_Returns_Same_Token()
    {
        _tokenStore.Replace(Token("original-token"));

        var expected = _tokenStore.Capture();

        var challenge = Challenge();

        SetupResponse(challenge);

        _requestRecovery
            .Setup(x => x.RecoverAsync(
                expected,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
            {
                _tokenStore.TryRotate(
                    expected,
                    Token("original-token"))
                    .Should().BeTrue();

                return _tokenStore.Capture();
            });

        var result = await CreateClient().SendAsync(
            "POST",
            ResourceEndpoint,
            new { Name = "Product" },
            ct: TestContext.Current.CancellationToken);

        result.Should().BeSameAs(challenge);

        VerifyRequests(Times.Once());
        VerifyRecovery(Times.Once());

        _tokenStore.Capture().Generation
            .Should().Be(expected.Generation + 1);
    }
}
