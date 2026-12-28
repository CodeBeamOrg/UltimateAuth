using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Credentials;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.Credentials.Reference;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using CodeBeam.UltimateAuth.Users;
using Microsoft.Extensions.DependencyInjection;
using System.Net;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class ResetPasswordTests
{
    [Fact]
    public async Task Begin_reset_with_token_should_notify_without_exposing_token()
    {
        var (createdRuntime, notifier) = await CreateRuntimeAsync();
        await using var runtime = createdRuntime;
        await using var scope = runtime.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<ICredentialManagementService>();

        var result = await service.BeginResetAsync(
            BeginContext(),
            BeginRequest(ResetCodeType.Token), ct: TestContext.Current.CancellationToken);

        var notification = notifier.Notifications.Should()
            .ContainSingle().Subject;

        notification.Token.Should().NotBeNullOrWhiteSpace();
        notification.Token.Length.Should().BeGreaterThan(20);
        notification.CodeType.Should().Be(ResetCodeType.Token);
        notification.CredentialType.Should().Be(CredentialType.Password);
        notification.ExpiresAt.Should().Be(result.ExpiresAt);
        result.ExpiresAt.Should().BeAfter(runtime.Clock.UtcNow);

        // The public JSON response must not contain the reset proof.
        using var json = JsonDocument.Parse(JsonSerializer.Serialize(result, new JsonSerializerOptions(JsonSerializerDefaults.Web)));

        json.RootElement.TryGetProperty("token", out _).Should().BeFalse();
        JsonSerializer.Serialize(result)
            .Should().NotContain(notification.Token);

        var json1 = JsonSerializer.Serialize(result, new JsonSerializerOptions(JsonSerializerDefaults.Web));

        using var document = JsonDocument.Parse(json1);

        document.RootElement
            .EnumerateObject()
            .Select(property => property.Name)
            .Should()
            .BeEquivalentTo(
                new[] { "expiresAt" },
                "public reset response must contain only the approved fields");

        json1.Should().NotContain(
            notification.Token,
            "the reset proof must be delivered only through the notifier");
    }

    [Fact]
    public async Task Begin_reset_with_code_should_notify_numeric_code()
    {
        var (createdRuntime, notifier) = await CreateRuntimeAsync();
        await using var runtime = createdRuntime;

        await using var scope = runtime.CreateAsyncScope();
        await scope.ServiceProvider.GetRequiredService<ICredentialManagementService>().BeginResetAsync(
            BeginContext(),
            BeginRequest(ResetCodeType.Code), ct: TestContext.Current.CancellationToken);

        var notification = notifier.Notifications.Should()
            .ContainSingle().Subject;

        notification.CodeType.Should().Be(ResetCodeType.Code);
        notification.Token.Should().MatchRegex("^[0-9]{6}$");
    }

    [Fact]
    public async Task Begin_reset_for_unknown_user_should_not_notify()
    {
        var (createdRuntime, notifier) = await CreateRuntimeAsync();
        await using var runtime = createdRuntime;

        await using var scope = runtime.CreateAsyncScope();
        var result = await scope.ServiceProvider.GetRequiredService<ICredentialManagementService>()
            .BeginResetAsync(
                BeginContext(),
                BeginRequest(
                    ResetCodeType.Token,
                    "unknown@test.com"), ct: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result.ExpiresAt.Should().BeAfter(runtime.Clock.UtcNow);
        notifier.Notifications.Should().BeEmpty();
    }

    [Theory]
    [InlineData(ResetCodeType.Token)]
    [InlineData(ResetCodeType.Code)]
    public async Task Reset_password_with_valid_proof_should_change_password(ResetCodeType codeType)
    {
        var (createdRuntime, notifier) = await CreateRuntimeAsync();
        await using var runtime = createdRuntime;
        await using var scope = runtime.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<ICredentialManagementService>();

        var userKey = await GetAdminUserKeyAsync(runtime);

        var token = await BeginAndCaptureAsync(runtime, notifier, codeType);

        var result = await service.CompleteResetAsync(CompleteContext(), CompleteRequest(token, "newpass123"), ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();

        await AssertPasswordAsync(runtime, userKey, "newpass123");

        await AssertPasswordRejectedAsync(runtime, userKey, "admin");
    }

    [Fact]
    public async Task Reset_password_with_same_password_should_not_consume_token()
    {
        var (createdRuntime, notifier) = await CreateRuntimeAsync();
        await using var runtime = createdRuntime;
        await using var scope = runtime.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<ICredentialManagementService>();

        var userKey = await GetAdminUserKeyAsync(runtime);

        var token = await BeginAndCaptureAsync(
            runtime,
            notifier,
            ResetCodeType.Token);

        var exception = await Assert.ThrowsAsync<UAuthValidationException>(
            () => service.CompleteResetAsync(
                CompleteContext(),
                CompleteRequest(token, "admin"),
                ct: TestContext.Current.CancellationToken));

        exception.Code.Should().NotBe("invalid_reset_proof");

        await AssertPasswordAsync(
            runtime, userKey, "admin");

        // Password policy failure must not consume the proof.
        var retry = await service.CompleteResetAsync(
            CompleteContext(),
            CompleteRequest(token, "DifferentPassword123!"),
            ct: TestContext.Current.CancellationToken);

        retry.IsSuccess.Should().BeTrue();

        await AssertPasswordAsync(
            runtime, userKey, "DifferentPassword123!");

        // A successfully consumed proof must not be reusable.
        await AssertInvalidResetProofAsync(
            () => service.CompleteResetAsync(
                CompleteContext(),
                CompleteRequest(token, "AnotherPassword123!"),
                ct: TestContext.Current.CancellationToken));

        await AssertPasswordAsync(
            runtime, userKey, "DifferentPassword123!");

        await AssertPasswordRejectedAsync(
            runtime, userKey, "AnotherPassword123!");
    }

    [Fact]
    public async Task Reset_token_should_lock_after_max_attempts()
    {
        const int maxAttempts = 3;

        var (createdRuntime, notifier) = await CreateRuntimeAsync(maxAttempts);
        await using var runtime = createdRuntime;
        await using var scope = runtime.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<ICredentialManagementService>();

        var userKey = await GetAdminUserKeyAsync(runtime);

        var token = await BeginAndCaptureAsync(
            runtime,
            notifier,
            ResetCodeType.Code);

        var wrongToken = token == "000000"
            ? "000001"
            : "000000";

        for (var i = 0; i < maxAttempts; i++)
        {
            await AssertInvalidResetProofAsync(
                () => service.CompleteResetAsync(
                    CompleteContext(),
                    CompleteRequest(wrongToken, "newpass123"),
                    ct: TestContext.Current.CancellationToken));

            await AssertPasswordAsync(
                runtime, userKey, "admin");
        }

        // Even the correct proof must be rejected after lockout.
        await AssertInvalidResetProofAsync(
            () => service.CompleteResetAsync(
                CompleteContext(),
                CompleteRequest(token, "newpass123"),
                ct: TestContext.Current.CancellationToken));

        await AssertPasswordAsync(
            runtime, userKey, "admin");

        await AssertPasswordRejectedAsync(
            runtime, userKey, "newpass123");
    }

    [Fact]
    public async Task Reset_token_should_be_single_use()
    {
        var (createdRuntime, notifier) = await CreateRuntimeAsync();
        await using var runtime = createdRuntime;
        await using var scope = runtime.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<ICredentialManagementService>();

        var userKey = await GetAdminUserKeyAsync(runtime);

        var token = await BeginAndCaptureAsync(
            runtime,
            notifier,
            ResetCodeType.Token);

        var first = await service.CompleteResetAsync(
            CompleteContext(),
            CompleteRequest(token, "newpass123"),
            ct: TestContext.Current.CancellationToken);

        first.IsSuccess.Should().BeTrue();

        await AssertPasswordAsync(
            runtime, userKey, "newpass123");

        await AssertInvalidResetProofAsync(
            () => service.CompleteResetAsync(
                CompleteContext(),
                CompleteRequest(token, "anotherpass"),
                ct: TestContext.Current.CancellationToken));

        await AssertPasswordAsync(
            runtime, userKey, "newpass123");

        await AssertPasswordRejectedAsync(
            runtime, userKey, "anotherpass");

        await AssertPasswordRejectedAsync(
            runtime, userKey, "admin");
    }

    [Fact]
    public async Task Reset_token_should_not_change_password_if_expired()
    {
        var (createdRuntime, notifier) = await CreateRuntimeAsync();
        await using var runtime = createdRuntime;
        await using var scope = runtime.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<ICredentialManagementService>();

        var userKey = await GetAdminUserKeyAsync(runtime);

        var token = await BeginAndCaptureAsync(
            runtime,
            notifier,
            ResetCodeType.Token);

        var notification = notifier.Notifications.Single();

        runtime.Clock.Advance(
            notification.ExpiresAt - runtime.Clock.UtcNow
            + TimeSpan.FromSeconds(1));

        await AssertInvalidResetProofAsync(
            () => service.CompleteResetAsync(
                CompleteContext(),
                CompleteRequest(token, "newpass123"),
                ct: TestContext.Current.CancellationToken));

        await AssertPasswordAsync(
            runtime, userKey, "admin");

        await AssertPasswordRejectedAsync(
            runtime, userKey, "newpass123");
    }

    [Theory]
    [InlineData(ResetCodeType.Token)]
    [InlineData(ResetCodeType.Code)]
    public async Task Reset_password_with_invalid_proof_should_allow_valid_retry(ResetCodeType codeType)
    {
        var (createdRuntime, notifier) = await CreateRuntimeAsync();
        await using var runtime = createdRuntime;
        await using var scope = runtime.CreateAsyncScope();
        var service = scope.ServiceProvider.GetRequiredService<ICredentialManagementService>();

        var userKey = await GetAdminUserKeyAsync(runtime);

        var token = await BeginAndCaptureAsync(
            runtime,
            notifier,
            codeType);

        var wrongToken = token == "000000"
            ? "000001"
            : "000000";

        await AssertInvalidResetProofAsync(
            () => service.CompleteResetAsync(
                CompleteContext(),
                CompleteRequest(wrongToken, "newpass123"),
                ct: TestContext.Current.CancellationToken));

        await AssertPasswordAsync(
            runtime, userKey, "admin");

        var result = await service.CompleteResetAsync(
            CompleteContext(),
            CompleteRequest(token, "newpass123"),
            ct: TestContext.Current.CancellationToken);

        result.IsSuccess.Should().BeTrue();

        await AssertPasswordAsync(
            runtime, userKey, "newpass123");

        await AssertPasswordRejectedAsync(
            runtime, userKey, "admin");
    }

    private static async Task<(TestAuthRuntime Runtime, RecordingCredentialResetNotifier Notifier)> CreateRuntimeAsync(int maxAttempts = 3)
    {
        var notifier = new RecordingCredentialResetNotifier();

        var runtime = await TestAuthRuntime.CreateAsync(
            configureServer: options =>
                options.ResetCredential.MaxAttempts = maxAttempts,
            configureServices: services =>
                services.AddSingleton<ICredentialResetNotifier>(notifier));

        return (runtime, notifier);
    }

    private static async Task<JsonElement> AssertResetFailureAsync(
    HttpResponseMessage response,
    string expectedError = "invalid_reset_proof")
    {
        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        response.Content.Headers.ContentType.Should().NotBeNull();
        response.Content.Headers.ContentType!.MediaType
            .Should().Be("application/problem+json");

        using var document = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync(
                TestContext.Current.CancellationToken));

        var problem = document.RootElement;

        problem.GetProperty("status").GetInt32()
            .Should().Be(400);

        problem.GetProperty("detail").GetString()
            .Should().Be(expectedError);

        problem.GetProperty("type").GetString()
            .Should().EndWith($"/{expectedError}");

        return problem.Clone();
    }

    private static async Task AssertEquivalentResetFailuresAsync(HttpResponseMessage first, HttpResponseMessage second)
    {
        var firstProblem = await AssertResetFailureAsync(first);
        var secondProblem = await AssertResetFailureAsync(second);

        var firstProperties = firstProblem
            .EnumerateObject()
            .Where(p => p.Name != "traceId")
            .ToDictionary(p => p.Name, p => p.Value.GetRawText());

        var secondProperties = secondProblem
            .EnumerateObject()
            .Where(p => p.Name != "traceId")
            .ToDictionary(p => p.Name, p => p.Value.GetRawText());

        firstProperties.Should().BeEquivalentTo(secondProperties);
    }

    private static async Task<string> BeginAndCaptureAsync(
        TestAuthRuntime runtime,
        RecordingCredentialResetNotifier notifier,
        ResetCodeType codeType)
    {
        await using var scope = runtime.CreateAsyncScope();
        await scope.ServiceProvider.GetRequiredService<ICredentialManagementService>().BeginResetAsync(
            BeginContext(),
            BeginRequest(codeType));

        return notifier.Notifications.Should()
            .ContainSingle().Subject.Token;
    }

    private static CodeBeam.UltimateAuth.Core.Contracts.AccessContext
        BeginContext() =>
        TestAccessContext.WithAction(
            UAuthActions.Credentials.BeginResetAnonymous);

    private static CodeBeam.UltimateAuth.Core.Contracts.AccessContext
        CompleteContext() =>
        TestAccessContext.WithAction(
            UAuthActions.Credentials.CompleteResetAnonymous);

    private static BeginResetCredentialRequest BeginRequest(
        ResetCodeType codeType,
        string identifier = "admin") => new()
        {
            Identifier = identifier,
            CredentialType = CredentialType.Password,
            ResetCodeType = codeType
        };

    private static CompleteResetCredentialRequest CompleteRequest(
        string token,
        string newSecret) => new()
        {
            Identifier = "admin",
            CredentialType = CredentialType.Password,
            ResetToken = token,
            NewSecret = newSecret
        };

    private sealed class RecordingCredentialResetNotifier : ICredentialResetNotifier
    {
        public List<CredentialResetNotification> Notifications { get; } = [];

        public Task NotifyAsync(
            CredentialResetNotification notification,
            CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            Notifications.Add(notification);
            return Task.CompletedTask;
        }
    }

    private static async Task AssertPasswordAsync(TestAuthRuntime runtime, UserKey userKey, string expectedPassword)
    {
        await using var scope = runtime.CreateAsyncScope();

        var storeFactory = scope.ServiceProvider
            .GetRequiredService<IPasswordCredentialStoreFactory>();

        var hasher = scope.ServiceProvider
            .GetRequiredService<IUAuthPasswordHasher>();

        var store = storeFactory.Create(TenantKeys.Single);

        var credentials = await store.GetByUserAsync(userKey);

        var credential = credentials.Single();

        hasher.Verify(
            credential.SecretHash,
            expectedPassword).Should().BeTrue();
    }

    private static async Task AssertPasswordRejectedAsync(TestAuthRuntime runtime, UserKey userKey, string rejectedPassword)
    {
        await using var scope = runtime.CreateAsyncScope();

        var storeFactory = scope.ServiceProvider
            .GetRequiredService<IPasswordCredentialStoreFactory>();

        var hasher = scope.ServiceProvider
            .GetRequiredService<IUAuthPasswordHasher>();

        var store = storeFactory.Create(TenantKeys.Single);

        var credentials = await store.GetByUserAsync(userKey);

        var credential = credentials.Single();

        hasher.Verify(
            credential.SecretHash,
            rejectedPassword).Should().BeFalse();
    }

    private static async Task AssertInvalidResetProofAsync(Func<Task> action)
    {
        var exception = await Assert.ThrowsAsync<UAuthValidationException>(action);
        exception.Code.Should().Be("invalid_reset_proof");
    }


    private static async Task<UserKey> GetAdminUserKeyAsync(TestAuthRuntime runtime)
    {
        await using var scope = runtime.CreateAsyncScope();

        var resolver = scope.ServiceProvider
            .GetRequiredService<ILoginIdentifierResolver>();

        var resolution = await resolver.ResolveAsync(
            TenantKeys.Single,
            "admin",
            CancellationToken.None);

        resolution.Should().NotBeNull();
        return resolution!.UserKey!.Value;
    }
}
