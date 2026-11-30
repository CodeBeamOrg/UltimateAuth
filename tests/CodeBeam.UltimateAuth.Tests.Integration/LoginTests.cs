using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Tests.Integration.Infrastructure;
using CodeBeam.UltimateAuth.Users.Contracts;
using Microsoft.AspNetCore.Mvc.Testing;
using System.Net;
using System.Net.Http.Json;

namespace CodeBeam.UltimateAuth.Tests.Integration;

public class LoginTests : IDisposable
{
    private const string LoginEndpoint = "/auth/login";
    private const string ValidIdentifier = "admin";
    private const string ValidSecret = "admin";

    // Each test owns its host so clock changes and account state cannot leak.
    private readonly AuthServerFactory _factory = new();

    public void Dispose() => _factory.Dispose();

    [Fact]
    public async Task Login_WithValidCredentials_ShouldIssueSessionCredential()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient($"valid-session-{Guid.NewGuid():N}");

        var response = await CsrfTestClient.PostJsonAsync(client,
            "/auth/login",
            new
            {
                identifier = user.Identifier,
                secret = user.Secret
            });

        response.StatusCode.Should().Be(HttpStatusCode.Found);

        response.Headers.TryGetValues("Set-Cookie", out var cookies).Should().BeTrue();
        cookies.Should().NotBeNullOrEmpty();

        var cookie = GetSessionCookie(response);
        cookie.Should().NotBeNullOrWhiteSpace();
    }

    [Fact]
    public async Task Login_WithValidCredentials_ShouldCreateUsableAuthenticatedSession()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var deviceId = $"usable-session-{Guid.NewGuid():N}";
        using var client = CreateClient(deviceId);
        var loginResponse = await LoginAsync(client, user.Identifier, user.Secret);
        loginResponse.StatusCode.Should().Be(HttpStatusCode.Found);

        var cookie = GetSessionCookie(loginResponse);

        using var authenticatedClient = CreateClient(deviceId);
        authenticatedClient.DefaultRequestHeaders.Add("Cookie", cookie);

        var response = await CsrfTestClient.PostJsonAsync(authenticatedClient,
            "/auth/me/sessions/chains",
            new PageRequest
            {
                PageNumber = 1,
                PageSize = 10
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content.ReadFromJsonAsync<PagedResult<SessionChainSummary>>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.Items.Should().NotBeEmpty();

        var currentChain = result.Items.Single(x => x.IsCurrentDevice);

        currentChain.ActiveSessionId.Should().NotBeNull();
        currentChain.IsRevoked.Should().BeFalse();
    }

    [Fact]
    public async Task Login_WithInvalidPassword_ShouldNotAuthenticateUser()
    {
        using var client = CreateClient();

        var response = await LoginAsync(client, ValidIdentifier, "wrong-password");

        response.StatusCode.Should().BeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Found);

        response.Headers.TryGetValues("Set-Cookie", out _).Should().BeFalse();
    }

    [Fact]
    public async Task Login_WithUnknownIdentifier_ShouldNotAuthenticateUser()
    {
        using var client = CreateClient();

        var response = await LoginAsync(client, "unknown-user", ValidSecret);

        response.StatusCode.Should().BeOneOf(HttpStatusCode.Unauthorized, HttpStatusCode.Found);

        response.Headers.TryGetValues("Set-Cookie", out _).Should().BeFalse();
    }

    [Theory]
    [InlineData("", "admin")]
    [InlineData(" ", "admin")]
    [InlineData("admin", "")]
    [InlineData("admin", " ")]
    public async Task Login_WithMissingCredentials_ShouldNotAuthenticateUser(string identifier, string secret)
    {
        using var client = CreateClient();

        var response = await LoginAsync(
            client,
            identifier,
            secret);

        response.StatusCode.Should().BeOneOf(
            HttpStatusCode.Unauthorized,
            HttpStatusCode.Found);

        response.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task Login_WithUnsupportedContentType_ShouldNotAuthenticateUser()
    {
        using var client = CreateClient();

        using var content = new StringContent(
            "identifier=admin&secret=admin");

        var response = await CsrfTestClient.PostAsync(client,
            LoginEndpoint,
            content);

        response.StatusCode.Should().BeOneOf(
            HttpStatusCode.Unauthorized,
            HttpStatusCode.Found);

        response.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task Login_WithInvalidPassword_ShouldNotIssueSessionCredential()
    {
        using var client = CreateClient();

        var response = await LoginAsync(
            client,
            ValidIdentifier,
            "definitely-wrong-password");

        response.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task Login_WithUnknownIdentifier_ShouldBehaveLikeInvalidPassword()
    {
        using var invalidPasswordClient = CreateClient(
            "enumeration-device-1111111111111111");

        using var unknownUserClient = CreateClient(
            "enumeration-device-2222222222222222");

        var invalidPasswordResponse = await LoginAsync(
            invalidPasswordClient,
            ValidIdentifier,
            "definitely-wrong-password");

        var unknownUserResponse = await LoginAsync(
            unknownUserClient,
            "user-that-does-not-exist",
            "definitely-wrong-password");

        invalidPasswordResponse.StatusCode
            .Should()
            .Be(unknownUserResponse.StatusCode);

        invalidPasswordResponse.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        unknownUserResponse.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task Login_AfterMaximumFailedAttempts_ShouldRejectCorrectPassword()
    {
        using var client = CreateClient(
            "lockout-device-111111111111111111");

        var firstFailure = await LoginAsync(
            client,
            ValidIdentifier,
            "wrong-password-1");

        firstFailure.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        var secondFailure = await LoginAsync(
            client,
            ValidIdentifier,
            "wrong-password-2");

        secondFailure.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        var correctPasswordDuringLockout = await LoginAsync(
            client,
            ValidIdentifier,
            ValidSecret);

        correctPasswordDuringLockout.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        correctPasswordDuringLockout.StatusCode.Should().BeOneOf(
            HttpStatusCode.Unauthorized,
            HttpStatusCode.Found);
    }

    [Fact]
    public async Task Login_AfterLockoutExpires_ShouldAllowCorrectCredentials()
    {
        _factory.Clock.Reset();

        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"lockout-expiry-{Guid.NewGuid():N}");

        await LoginAsync(
            client,
            user.Identifier,
            "wrong-password-1");

        await LoginAsync(
            client,
            user.Identifier,
            "wrong-password-2");

        var duringLockout = await LoginAsync(
            client,
            user.Identifier,
            user.Secret);

        duringLockout.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        _factory.Clock.Advance(
            TimeSpan.FromSeconds(11));

        var afterLockout = await LoginAsync(
            client,
            user.Identifier,
            user.Secret);

        afterLockout.StatusCode.Should()
            .Be(HttpStatusCode.Found);

        afterLockout.Headers
            .TryGetValues("Set-Cookie", out var cookies)
            .Should().BeTrue();

        cookies.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task TryLogin_WithValidCredentials_ShouldReturnSuccessfulPreview()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"try-login-valid-{Guid.NewGuid():N}");

        var response = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier = user.Identifier,
                secret = user.Secret
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result =
            await response.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();

        result!.IsSuccess.Should().BeTrue();
        result.Reason.Should().BeNull();
        result.PreviewReceipt.Should().NotBeNullOrWhiteSpace();

        response.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task TryLogin_WithValidCredentials_ShouldNotAuthenticateUser()
    {
        using var client = CreateClient(
            "try-login-device-2222222222222222");

        var response = await CsrfTestClient.PostJsonAsync(client, "/auth/try-login", new
        {
            identifier = ValidIdentifier,
            secret = ValidSecret
        });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.IsSuccess.Should().BeTrue();

        var meResponse = await client.PostAsJsonAsync(
            "/auth/me/profile/get",
            new GetProfileRequest
            {
                ProfileKey = null
            }, cancellationToken: TestContext.Current.CancellationToken);

        meResponse.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task TryLogin_WithInvalidCredentials_ShouldReturnFailedPreviewWithoutSession()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"try-invalid-{Guid.NewGuid():N}");

        var response = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier = user.Identifier,
                secret = "wrong-password"
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result =
            await response.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.IsSuccess.Should().BeFalse();
        result.Reason.Should().Be(AuthFailureReason.InvalidCredentials);
        result.PreviewReceipt.Should().BeNull();

        response.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task TryLogin_WithMissingCredentials_ShouldReturnFailedPreview()
    {
        using var client = CreateClient(
            "try-login-device-4444444444444444");

        var response = await CsrfTestClient.PostJsonAsync(client, "/auth/try-login", new
        {
            identifier = "",
            secret = ""
        });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.IsSuccess.Should().BeFalse();
        result.Reason.Should().Be(AuthFailureReason.InvalidCredentials);
        result.PreviewReceipt.Should().BeNull();
    }

    [Fact]
    public async Task Login_WithValidPreviewReceipt_ShouldAuthenticateUser()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"preview-valid-{Guid.NewGuid():N}");

        var previewResponse = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier = user.Identifier,
                secret = user.Secret
            });

        previewResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var preview =
            await previewResponse.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        preview.Should().NotBeNull();
        preview!.IsSuccess.Should().BeTrue();
        preview.PreviewReceipt.Should().NotBeNullOrWhiteSpace();

        var loginResponse = await CsrfTestClient.PostJsonAsync(client,
            LoginEndpoint,
            new
            {
                identifier = user.Identifier,
                secret = user.Secret,
                previewReceipt = preview.PreviewReceipt
            });

        loginResponse.StatusCode.Should().Be(HttpStatusCode.Found);

        loginResponse.Headers
            .TryGetValues("Set-Cookie", out var cookies)
            .Should().BeTrue();

        cookies.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task Login_WithPreviewReceiptFromDifferentDevice_ShouldNotTrustReceipt()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var previewClient = CreateClient(
            $"receipt-owner-{Guid.NewGuid():N}");

        var previewResponse = await CsrfTestClient.PostJsonAsync(previewClient,
            "/auth/try-login",
            new
            {
                identifier = user.Identifier,
                secret = user.Secret
            });

        previewResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var preview = await previewResponse.Content
            .ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        preview.Should().NotBeNull();
        preview!.IsSuccess.Should().BeTrue();
        preview.PreviewReceipt.Should().NotBeNullOrWhiteSpace();

        // Attempt to use the valid receipt from another device.
        using var attackerClient = CreateClient(
            $"receipt-attacker-{Guid.NewGuid():N}");

        var response = await attackerClient.PostAsJsonAsync(
            "/auth/login",
            new
            {
                identifier = user.Identifier,
                secret = "wrong-password",
                previewReceipt = preview.PreviewReceipt
            }, cancellationToken: TestContext.Current.CancellationToken);

        response.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task Login_WithPreviewReceiptAndDifferentSecret_ShouldNotAuthenticate()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"preview-different-secret-{Guid.NewGuid():N}");

        var previewResponse = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier = user.Identifier,
                secret = user.Secret
            });

        var preview =
            await previewResponse.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        preview.Should().NotBeNull();
        preview!.IsSuccess.Should().BeTrue();
        preview.PreviewReceipt.Should().NotBeNullOrWhiteSpace();

        var loginResponse = await client.PostAsJsonAsync(
            LoginEndpoint,
            new
            {
                identifier = user.Identifier,
                secret = "different-secret",
                previewReceipt = preview.PreviewReceipt
            }, cancellationToken: TestContext.Current.CancellationToken);

        loginResponse.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task Login_WithPreviewReceiptAndDifferentIdentifier_ShouldFallBackToNormalAuthentication()
    {
        var receiptOwner = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var otherUser = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"preview-different-identifier-{Guid.NewGuid():N}");

        // Create receipt for user A.
        var previewResponse = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier = receiptOwner.Identifier,
                secret = receiptOwner.Secret
            });

        previewResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var preview =
            await previewResponse.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        preview.Should().NotBeNull();
        preview!.IsSuccess.Should().BeTrue();
        preview.PreviewReceipt.Should().NotBeNullOrWhiteSpace();

        // Present user A's receipt while authenticating as user B.
        //
        // The receipt must NOT be trusted for user B, but it also must not
        // prevent user B from authenticating with valid credentials.
        var loginResponse = await CsrfTestClient.PostJsonAsync(client,
            LoginEndpoint,
            new
            {
                identifier = otherUser.Identifier,
                secret = otherUser.Secret,
                previewReceipt = preview.PreviewReceipt
            });

        loginResponse.StatusCode.Should().Be(HttpStatusCode.Found);

        loginResponse.Headers
            .TryGetValues("Set-Cookie", out var cookies)
            .Should().BeTrue();

        cookies.Should().NotBeNullOrEmpty();

        GetSessionCookie(loginResponse)
            .Should().NotBeNullOrWhiteSpace();
    }

    [Fact]
    public async Task Login_WithPreviewReceiptFromDifferentIdentifier_ShouldNotBypassCredentialValidation()
    {
        var receiptOwner = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var otherUser = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"preview-cross-user-{Guid.NewGuid():N}");

        var previewResponse = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier = receiptOwner.Identifier,
                secret = receiptOwner.Secret
            });

        var preview =
            await previewResponse.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        preview.Should().NotBeNull();
        preview!.IsSuccess.Should().BeTrue();
        preview.PreviewReceipt.Should().NotBeNullOrWhiteSpace();

        // Receipt belongs to user A.
        // Attempt user B authentication with INVALID credentials.
        var loginResponse = await CsrfTestClient.PostJsonAsync(client,
            LoginEndpoint,
            new
            {
                identifier = otherUser.Identifier,
                secret = "definitely-wrong-password",
                previewReceipt = preview.PreviewReceipt
            });

        loginResponse.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task Login_WithUnknownPreviewReceipt_ShouldFallBackToNormalLoginValidation()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"unknown-receipt-{Guid.NewGuid():N}");

        var response = await CsrfTestClient.PostJsonAsync(client,
            LoginEndpoint,
            new
            {
                identifier = user.Identifier,
                secret = user.Secret,
                previewReceipt = $"unknown-{Guid.NewGuid():N}"
            });

        response.StatusCode.Should().Be(HttpStatusCode.Found);

        response.Headers
            .TryGetValues("Set-Cookie", out var cookies)
            .Should().BeTrue();

        cookies.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task PreviewReceipt_AfterSuccessfulCommit_ShouldBeConsumed()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"preview-consume-{Guid.NewGuid():N}");

        var previewResponse = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier = user.Identifier,
                secret = user.Secret
            });

        var preview =
            await previewResponse.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        preview.Should().NotBeNull();
        preview!.IsSuccess.Should().BeTrue();
        preview.PreviewReceipt.Should().NotBeNullOrWhiteSpace();

        var firstCommit = await CsrfTestClient.PostJsonAsync(client,
            LoginEndpoint,
            new
            {
                identifier = user.Identifier,
                secret = user.Secret,
                previewReceipt = preview.PreviewReceipt
            });

        firstCommit.StatusCode.Should().Be(HttpStatusCode.Found);

        firstCommit.Headers
            .TryGetValues("Set-Cookie", out var cookies)
            .Should().BeTrue();

        cookies.Should().NotBeNullOrEmpty();

        // Receipt has now been consumed.
        //
        // Reusing it must not grant any special trust. The request should
        // simply fall back to normal credential validation.
        var secondCommit = await CsrfTestClient.PostJsonAsync(client,
            LoginEndpoint,
            new
            {
                identifier = user.Identifier,
                secret = "wrong-after-consumption",
                previewReceipt = preview.PreviewReceipt
            });

        secondCommit.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task Login_WithRepeatedInvalidCredentials_ShouldLockAccount()
    {
        using var client = CreateClient(
            "lockout-device-111111111111111111");

        var first = await client.PostAsJsonAsync(
            "/auth/login",
            new
            {
                identifier = ValidIdentifier,
                secret = "wrong-password-1"
            }, cancellationToken: TestContext.Current.CancellationToken);

        first.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        var second = await CsrfTestClient.PostJsonAsync(client,
            "/auth/login",
            new
            {
                identifier = ValidIdentifier,
                secret = "wrong-password-2"
            });

        second.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        // Correct credentials must not bypass an active lockout.
        var correctLogin = await client.PostAsJsonAsync(
            "/auth/login",
            new
            {
                identifier = ValidIdentifier,
                secret = ValidSecret
            }, cancellationToken: TestContext.Current.CancellationToken);

        correctLogin.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task TryLogin_WithRepeatedInvalidCredentials_ShouldParticipateInLockout()
    {
        using var client = CreateClient(
            "try-lockout-device-222222222222222");

        var first = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier = ValidIdentifier,
                secret = "wrong-password-1"
            });

        var firstResult =
            await first.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        firstResult.Should().NotBeNull();
        firstResult!.IsSuccess.Should().BeFalse();

        var second = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier = ValidIdentifier,
                secret = "wrong-password-2"
            });

        var secondResult = await second.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        secondResult.Should().NotBeNull();
        secondResult!.IsSuccess.Should().BeFalse();

        // Account should now be locked.
        var correctAttempt = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier = ValidIdentifier,
                secret = ValidSecret
            });

        var correctResult =
            await correctAttempt.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        correctResult.Should().NotBeNull();
        correctResult!.IsSuccess.Should().BeFalse();
        correctResult.Reason.Should().Be(AuthFailureReason.InvalidCredentials);
        correctResult.RemainingAttempts.Should().BeNull();
        correctResult.LockoutUntilUtc.Should().BeNull();
    }

    [Fact]
    public async Task TryLogin_WithValidCredentials_ShouldNotConsumeFailureAttempt()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"try-no-failure-{Guid.NewGuid():N}");

        var preview = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier = user.Identifier,
                secret = user.Secret
            });

        var previewResult =
            await preview.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        previewResult.Should().NotBeNull();
        previewResult!.IsSuccess.Should().BeTrue();

        var failure = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier = user.Identifier,
                secret = "wrong-password"
            });

        var failureResult =
            await failure.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        failureResult.Should().NotBeNull();
        failureResult!.IsSuccess.Should().BeFalse();
        failureResult.Reason.Should().Be(AuthFailureReason.InvalidCredentials);
    }

    [Fact]
    public async Task PreviewReceipt_WithDifferentSecret_ShouldNotSuppressFailureAccounting()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"receipt-accounting-{Guid.NewGuid():N}");

        var previewResponse = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier = user.Identifier,
                secret = user.Secret
            });

        previewResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var preview =
            await previewResponse.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        preview.Should().NotBeNull();
        preview!.IsSuccess.Should().BeTrue();
        preview.PreviewReceipt.Should().NotBeNullOrWhiteSpace();

        // Receipt was created for the correct secret.
        // Using it with another secret must NOT suppress failure accounting.
        var firstFailure = await client.PostAsJsonAsync(
            "/auth/login",
            new
            {
                identifier = user.Identifier,
                secret = "wrong-password-1",
                previewReceipt = preview.PreviewReceipt
            }, cancellationToken: TestContext.Current.CancellationToken);

        firstFailure.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        // MaxFailedAttempts = 2.
        // This must therefore be failure #2.
        var secondFailure = await client.PostAsJsonAsync(
            "/auth/login",
            new
            {
                identifier = user.Identifier,
                secret = "wrong-password-2"
            }, cancellationToken: TestContext.Current.CancellationToken);

        secondFailure.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        // Account must now be locked. Correct credentials cannot authenticate.
        var correctLogin = await client.PostAsJsonAsync(
            "/auth/login",
            new
            {
                identifier = user.Identifier,
                secret = user.Secret
            }, cancellationToken: TestContext.Current.CancellationToken);

        correctLogin.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task PreviewReceipt_FromDifferentDevice_ShouldNotSuppressFailureAccounting()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var receiptClient = CreateClient(
            $"receipt-device-a-{Guid.NewGuid():N}");

        var previewResponse = await CsrfTestClient.PostJsonAsync(receiptClient,
            "/auth/try-login",
            new
            {
                identifier = user.Identifier,
                secret = user.Secret
            });

        var preview =
            await previewResponse.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        preview.Should().NotBeNull();
        preview!.IsSuccess.Should().BeTrue();
        preview.PreviewReceipt.Should().NotBeNullOrWhiteSpace();

        using var otherDevice = CreateClient(
            $"receipt-device-b-{Guid.NewGuid():N}");

        // Different device must not be able to use the receipt
        // to suppress this failure.
        var firstFailure = await otherDevice.PostAsJsonAsync(
            LoginEndpoint,
            new
            {
                identifier = user.Identifier,
                secret = "wrong-password-1",
                previewReceipt = preview.PreviewReceipt
            }, cancellationToken: TestContext.Current.CancellationToken);

        firstFailure.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        // MaxFailedAttempts = 2. If the previous failure was correctly
        // accounted for, this second failure must lock the account.
        var secondFailure = await otherDevice.PostAsJsonAsync(
            LoginEndpoint,
            new
            {
                identifier = user.Identifier,
                secret = "wrong-password-2"
            }, cancellationToken: TestContext.Current.CancellationToken);

        secondFailure.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        var correctLogin = await otherDevice.PostAsJsonAsync(
            LoginEndpoint,
            new
            {
                identifier = user.Identifier,
                secret = user.Secret
            }, cancellationToken: TestContext.Current.CancellationToken);

        correctLogin.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task SuccessfulLogin_ShouldResetPreviousFailureAccounting()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"success-reset-{Guid.NewGuid():N}");

        // Failure #1
        var firstFailure = await CsrfTestClient.PostJsonAsync(client,
            LoginEndpoint,
            new
            {
                identifier = user.Identifier,
                secret = "wrong-password-1"
            });

        firstFailure.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        // Successful authentication must reset previous failure accounting.
        var success = await CsrfTestClient.PostJsonAsync(client,
            LoginEndpoint,
            new
            {
                identifier = user.Identifier,
                secret = user.Secret
            });

        success.StatusCode.Should().Be(HttpStatusCode.Found);

        success.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeTrue();

        // If the previous failure was reset, this is failure #1 again,
        // not failure #2 / lockout.
        var failureAfterSuccess = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier = user.Identifier,
                secret = "wrong-password-2"
            });

        var result = await failureAfterSuccess.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.IsSuccess.Should().BeFalse();
        result.Reason.Should().Be(AuthFailureReason.InvalidCredentials);
    }

    [Fact]
    public async Task Lockout_ShouldApplyAcrossDevices()
    {
        using var attackerDevice = CreateClient(
            "lockout-source-device-99999999999999");

        await attackerDevice.PostAsJsonAsync(
            "/auth/login",
            new
            {
                identifier = ValidIdentifier,
                secret = "wrong-password-1"
            }, cancellationToken: TestContext.Current.CancellationToken);

        await attackerDevice.PostAsJsonAsync(
            "/auth/login",
            new
            {
                identifier = ValidIdentifier,
                secret = "wrong-password-2"
            }, cancellationToken: TestContext.Current.CancellationToken);

        using var differentDevice = CreateClient(
            "lockout-other-device-000000000000000");

        var response = await differentDevice.PostAsJsonAsync(
            "/auth/login",
            new
            {
                identifier = ValidIdentifier,
                secret = ValidSecret
            }, cancellationToken: TestContext.Current.CancellationToken);

        response.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    #region HTTP Contract & Input Boundary

    [Fact]
    public async Task Login_WithFormPayload_ShouldAuthenticateUser()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"form-login-{Guid.NewGuid():N}");

        using var content = new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["Identifier"] = user.Identifier,
                ["Secret"] = user.Secret
            });

        var response = await CsrfTestClient.PostAsync(client,
            LoginEndpoint,
            content);

        response.StatusCode.Should().Be(HttpStatusCode.Found);

        response.Headers
            .TryGetValues("Set-Cookie", out var cookies)
            .Should().BeTrue();

        cookies.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task TryLogin_WithFormPayload_ShouldReturnSuccessfulPreview()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"form-try-login-{Guid.NewGuid():N}");

        using var content = new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["Identifier"] = user.Identifier,
                ["Secret"] = user.Secret
            });

        var response = await CsrfTestClient.PostAsync(client,
            "/auth/try-login",
            content);

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result =
            await response.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.IsSuccess.Should().BeTrue();
        result.PreviewReceipt.Should().NotBeNullOrWhiteSpace();

        response.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Theory]
    [InlineData("", "admin")]
    [InlineData(" ", "admin")]
    [InlineData("admin", "")]
    [InlineData("admin", " ")]
    [InlineData("", "")]
    [InlineData(" ", " ")]
    public async Task Login_WithMissingOrWhitespaceCredentials_ShouldNotAuthenticate(string identifier, string secret)
    {
        using var client = CreateClient($"invalid-input-device-{Guid.NewGuid():N}");

        var response = await CsrfTestClient.PostJsonAsync(client,
            "/auth/login",
            new
            {
                identifier,
                secret
            });

        response.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Theory]
    [InlineData("", "admin")]
    [InlineData(" ", "admin")]
    [InlineData("admin", "")]
    [InlineData("admin", " ")]
    [InlineData("", "")]
    [InlineData(" ", " ")]
    public async Task TryLogin_WithMissingOrWhitespaceCredentials_ShouldReturnInvalidCredentials(string identifier, string secret)
    {
        using var client = CreateClient($"invalid-preview-device-{Guid.NewGuid():N}");

        var response = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier,
                secret
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.IsSuccess.Should().BeFalse();
        result.Reason.Should().Be(AuthFailureReason.InvalidCredentials);
        result.PreviewReceipt.Should().BeNull();
    }

    [Fact]
    public async Task TryLogin_WithUnsupportedContentType_ShouldReturnBadRequest()
    {
        using var client = CreateClient(
            "content-type-device-333333333333333");

        using var content = new StringContent(
            "identifier=admin&secret=admin",
            System.Text.Encoding.UTF8,
            "text/plain");

        var response = await client.PostAsync("/auth/try-login", content, TestContext.Current.CancellationToken);

        response.StatusCode.Should().Be(HttpStatusCode.BadRequest);

        response.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task Login_WithUnsupportedContentType_ShouldNotAuthenticate()
    {
        using var client = CreateClient(
            "login-content-type-device-444444444");

        using var content = new StringContent(
            "identifier=admin&secret=admin",
            System.Text.Encoding.UTF8,
            "text/plain");

        var response = await client.PostAsync("/auth/login", content, TestContext.Current.CancellationToken);

        response.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        ((int)response.StatusCode)
            .Should().BeLessThan(500);
    }

    [Fact]
    public async Task TryLogin_WithEmptyJsonObject_ShouldReturnInvalidCredentials()
    {
        using var client = CreateClient(
            "empty-json-device-555555555555555");

        var response = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new { });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.IsSuccess.Should().BeFalse();
        result.Reason.Should().Be(AuthFailureReason.InvalidCredentials);
        result.PreviewReceipt.Should().BeNull();
    }

    [Fact]
    public async Task Login_WithEmptyJsonObject_ShouldNotAuthenticate()
    {
        using var client = CreateClient(
            "empty-login-json-device-66666666666");

        var response = await client.PostAsJsonAsync(
            "/auth/login",
            new { }, cancellationToken: TestContext.Current.CancellationToken);

        response.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        ((int)response.StatusCode)
            .Should().BeLessThan(500);
    }

    [Fact]
    public async Task Login_WithJsonPropertyNamesUsingDifferentCasing_ShouldAuthenticate()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"json-casing-{Guid.NewGuid():N}");

        using var content = JsonContent.Create(new Dictionary<string, string>
        {
            ["IDENTIFIER"] = user.Identifier,
            ["SECRET"] = user.Secret
        });

        var response = await CsrfTestClient.PostAsync(client,
            LoginEndpoint,
            content);

        response.StatusCode.Should().Be(HttpStatusCode.Found);

        response.Headers
            .TryGetValues("Set-Cookie", out var cookies)
            .Should().BeTrue();

        cookies.Should().NotBeNullOrEmpty();

        GetSessionCookie(response)
            .Should().NotBeNullOrWhiteSpace();
    }

    #endregion

    #region Identifier Enumeration & Failure Disclosure

    [Fact]
    public async Task Login_WithUnknownIdentifier_ShouldNotRevealWhetherUserExists()
    {
        using var unknownUserClient = CreateClient(
            $"enumeration-unknown-{Guid.NewGuid():N}");

        using var existingUserClient = CreateClient(
            $"enumeration-existing-{Guid.NewGuid():N}");

        var unknownResponse = await unknownUserClient.PostAsJsonAsync(
            "/auth/login",
            new
            {
                identifier = $"unknown-{Guid.NewGuid():N}",
                secret = "wrong-password"
            }, cancellationToken: TestContext.Current.CancellationToken);

        var existingResponse = await existingUserClient.PostAsJsonAsync(
            "/auth/login",
            new
            {
                identifier = ValidIdentifier,
                secret = "wrong-password"
            }, cancellationToken: TestContext.Current.CancellationToken);

        unknownResponse.StatusCode.Should().Be(existingResponse.StatusCode);

        unknownResponse.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        existingResponse.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task TryLogin_WithUnknownIdentifier_ShouldReturnSameFailureReasonAsWrongPassword()
    {
        var existingUser = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var unknownClient = CreateClient(
            $"unknown-{Guid.NewGuid():N}");

        using var existingClient = CreateClient(
            $"existing-{Guid.NewGuid():N}");

        var unknownResponse = await CsrfTestClient.PostJsonAsync(unknownClient,
            "/auth/try-login",
            new
            {
                identifier = $"unknown-{Guid.NewGuid():N}",
                secret = "wrong-password"
            });

        var existingResponse = await CsrfTestClient.PostJsonAsync(existingClient,
            "/auth/try-login",
            new
            {
                identifier = existingUser.Identifier,
                secret = "wrong-password"
            });

        unknownResponse.StatusCode.Should().Be(HttpStatusCode.OK);
        existingResponse.StatusCode.Should().Be(HttpStatusCode.OK);

        var unknownResult =
            await unknownResponse.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        var existingResult =
            await existingResponse.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        unknownResult.Should().NotBeNull();
        existingResult.Should().NotBeNull();

        unknownResult!.IsSuccess.Should().BeFalse();
        existingResult!.IsSuccess.Should().BeFalse();

        unknownResult.Reason
            .Should().Be(AuthFailureReason.InvalidCredentials);

        existingResult.Reason
            .Should().Be(AuthFailureReason.InvalidCredentials);

        unknownResult.PreviewReceipt.Should().BeNullOrWhiteSpace();
        existingResult.PreviewReceipt.Should().BeNullOrWhiteSpace();
    }

    [Fact]
    public async Task TryLogin_WithUnknownIdentifier_ShouldNotIssuePreviewReceipt()
    {
        using var client = CreateClient(
            $"unknown-receipt-{Guid.NewGuid():N}");

        var response = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier = $"unknown-{Guid.NewGuid():N}",
                secret = "some-password"
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result =
            await response.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();

        result!.IsSuccess.Should().BeFalse();
        result.Reason.Should().Be(AuthFailureReason.InvalidCredentials);
        result.PreviewReceipt.Should().BeNullOrWhiteSpace();

        response.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task TryLogin_WithWrongPassword_ShouldNotIssuePreviewReceipt()
    {
        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"wrong-password-{Guid.NewGuid():N}");

        var response = await CsrfTestClient.PostJsonAsync(client,
            "/auth/try-login",
            new
            {
                identifier = user.Identifier,
                secret = "definitely-wrong-password"
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result =
            await response.Content.ReadFromJsonAsync<TryLoginResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();

        result!.IsSuccess.Should().BeFalse();
        result.Reason.Should().Be(AuthFailureReason.InvalidCredentials);
        result.PreviewReceipt.Should().BeNullOrWhiteSpace();

        response.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task Login_WithUnknownIdentifier_ShouldNotReturnAuthenticationCredential()
    {
        using var client = CreateClient(
            $"unknown-credential-{Guid.NewGuid():N}");

        var response = await client.PostAsJsonAsync(
            "/auth/login",
            new
            {
                identifier = $"unknown-{Guid.NewGuid():N}",
                secret = ValidSecret
            }, cancellationToken: TestContext.Current.CancellationToken);

        response.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        ((int)response.StatusCode)
            .Should().BeLessThan(500);
    }

    #endregion

    [Fact]
    public async Task Login_FailuresOutsideFailureWindow_ShouldNotAccumulateTowardLockout()
    {
        _factory.Clock.Reset();

        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"failure-window-{Guid.NewGuid():N}");

        // Failure #1
        var firstFailure = await LoginAsync(
            client,
            user.Identifier,
            "wrong-password-1");

        firstFailure.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        // Default FailureWindow = 15 minutes.
        // Move beyond the window.
        _factory.Clock.Advance(
            TimeSpan.FromMinutes(16));

        // This should begin a new failure window,
        // rather than becoming failure #2 of the old window.
        var secondFailure = await LoginAsync(
            client,
            user.Identifier,
            "wrong-password-2");

        secondFailure.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        // If the old failure was incorrectly retained,
        // MaxFailedAttempts = 2 would have locked the account.
        var correctLogin = await LoginAsync(
            client,
            user.Identifier,
            user.Secret);

        correctLogin.Headers
            .TryGetValues("Set-Cookie", out var cookies)
            .Should().BeTrue();

        cookies.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task Login_BeforeLockoutExpires_ShouldRemainLocked()
    {
        _factory.Clock.Reset();

        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"active-lockout-{Guid.NewGuid():N}");

        await LoginAsync(
            client,
            user.Identifier,
            "wrong-password-1");

        await LoginAsync(
            client,
            user.Identifier,
            "wrong-password-2");

        _factory.Clock.Advance(
            TimeSpan.FromSeconds(9));

        var response = await LoginAsync(
            client,
            user.Identifier,
            user.Secret);

        response.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task Login_AtLockoutExpirationBoundary_ShouldAllowCorrectCredentials()
    {
        _factory.Clock.Reset();

        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            $"lockout-boundary-{Guid.NewGuid():N}");

        await LoginAsync(
            client,
            user.Identifier,
            "wrong-password-1");

        await LoginAsync(
            client,
            user.Identifier,
            "wrong-password-2");

        _factory.Clock.Advance(
            TimeSpan.FromSeconds(10));

        var response = await LoginAsync(
            client,
            user.Identifier,
            user.Secret);

        response.Headers
            .TryGetValues("Set-Cookie", out var cookies)
            .Should().BeTrue();

        cookies.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task Login_FailuresWithinFailureWindow_ShouldAccumulateTowardLockout()
    {
        using var factory = CreateDetailedFailureFactory();
        factory.Clock.Reset();

        var user = await factory.CreateLoginUserAsync(
            ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            factory,
            $"failure-window-inside-{Guid.NewGuid():N}");

        var first = await TryLoginAsync(
            client,
            user.Identifier,
            "wrong-password-1");

        first.IsSuccess.Should().BeFalse();
        first.Reason.Should().Be(AuthFailureReason.InvalidCredentials);
        first.RemainingAttempts.Should().Be(1);
        first.LockoutUntilUtc.Should().BeNull();

        factory.Clock.Advance(TimeSpan.FromMinutes(14));

        var second = await TryLoginAsync(
            client,
            user.Identifier,
            "wrong-password-2");

        second.IsSuccess.Should().BeFalse();
        second.Reason.Should().Be(AuthFailureReason.LockedOut);
        second.RemainingAttempts.Should().Be(0);
        second.LockoutUntilUtc.Should().NotBeNull();
    }

    [Fact]
    public async Task Login_FailureDuringLockout_ShouldNotExtendLockout_WhenExtendLockOnFailureIsDisabled()
    {
        using var factory = CreateDetailedFailureFactory();
        factory.Clock.Reset();

        var user = await factory.CreateLoginUserAsync(
            ct: TestContext.Current.CancellationToken);

        using var client = CreateClient(
            factory,
            $"lockout-no-extension-{Guid.NewGuid():N}");

        var first = await TryLoginAsync(
            client,
            user.Identifier,
            "wrong-password-1");

        first.IsSuccess.Should().BeFalse();
        first.Reason.Should().Be(AuthFailureReason.InvalidCredentials);

        var second = await TryLoginAsync(
            client,
            user.Identifier,
            "wrong-password-2");

        second.IsSuccess.Should().BeFalse();
        second.Reason.Should().Be(AuthFailureReason.LockedOut);
        second.LockoutUntilUtc.Should().NotBeNull();

        var originalLockoutUntil = second.LockoutUntilUtc!.Value;

        factory.Clock.Advance(TimeSpan.FromSeconds(5));

        var duringLockout = await TryLoginAsync(
            client,
            user.Identifier,
            "still-wrong");

        duringLockout.IsSuccess.Should().BeFalse();
        duringLockout.Reason.Should().Be(AuthFailureReason.LockedOut);

        duringLockout.LockoutUntilUtc
            .Should().Be(originalLockoutUntil);

        factory.Clock.Set(
            originalLockoutUntil.AddMilliseconds(1));

        var login = await LoginAsync(
            client,
            user.Identifier,
            user.Secret);

        login.StatusCode.Should().Be(HttpStatusCode.Found);

        login.Headers
            .TryGetValues("Set-Cookie", out var cookies)
            .Should().BeTrue();

        cookies.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task ConcurrentLoginFailures_ShouldNotLoseFailureAttempts()
    {
        using var factory = CreateDetailedFailureFactory();
        factory.Clock.Reset();

        var user = await factory.CreateLoginUserAsync(
            ct: TestContext.Current.CancellationToken);

        using var client1 = CreateClient(
            factory,
            $"concurrent-failure-1-{Guid.NewGuid():N}");

        using var client2 = CreateClient(
            factory,
            $"concurrent-failure-2-{Guid.NewGuid():N}");

        var task1 = TryLoginAsync(
            client1,
            user.Identifier,
            "wrong-password-1");

        var task2 = TryLoginAsync(
            client2,
            user.Identifier,
            "wrong-password-2");

        var results = await Task.WhenAll(task1, task2);

        results.Should().OnlyContain(x => !x.IsSuccess);

        using var verificationClient = CreateClient(
            factory,
            $"concurrent-failure-verification-{Guid.NewGuid():N}");

        var verification = await TryLoginAsync(
            verificationClient,
            user.Identifier,
            user.Secret);

        verification.IsSuccess.Should().BeFalse();
        verification.Reason.Should().Be(AuthFailureReason.LockedOut);
        verification.RemainingAttempts.Should().Be(0);
        verification.LockoutUntilUtc.Should().NotBeNull();
    }

    [Fact]
    public async Task ConcurrentSuccessfulLogins_FromDifferentDevices_ShouldCreateUsableSessions()
    {
        _factory.Clock.Reset();

        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var device1 = $"concurrent-success-1-{Guid.NewGuid():N}";
        var device2 = $"concurrent-success-2-{Guid.NewGuid():N}";

        using var client1 = CreateClient(device1);
        using var client2 = CreateClient(device2);

        var responses = await Task.WhenAll(
            LoginAsync(client1, user.Identifier, user.Secret),
            LoginAsync(client2, user.Identifier, user.Secret));

        responses.Should().OnlyContain(
            x => x.StatusCode == HttpStatusCode.Found);

        var cookie1 = GetSessionCookie(responses[0]);
        var cookie2 = GetSessionCookie(responses[1]);

        cookie1.Should().NotBe(cookie2);

        using var authenticatedClient1 = CreateClient(device1);
        using var authenticatedClient2 = CreateClient(device2);

        authenticatedClient1.DefaultRequestHeaders.Add("Cookie", cookie1);
        authenticatedClient2.DefaultRequestHeaders.Add("Cookie", cookie2);

        var sessionResponses = await Task.WhenAll(
            authenticatedClient1.PostAsJsonAsync(
                "/auth/me/sessions/chains",
                new PageRequest
                {
                    PageNumber = 1,
                    PageSize = 10
                }, cancellationToken: TestContext.Current.CancellationToken),

            authenticatedClient2.PostAsJsonAsync(
                "/auth/me/sessions/chains",
                new PageRequest
                {
                    PageNumber = 1,
                    PageSize = 10
                }, cancellationToken: TestContext.Current.CancellationToken));

        sessionResponses.Should().OnlyContain(
            x => x.StatusCode == HttpStatusCode.OK);

        var result1 =
            await sessionResponses[0]
                .Content
                .ReadFromJsonAsync<PagedResult<SessionChainSummary>>(cancellationToken: TestContext.Current.CancellationToken);

        var result2 =
            await sessionResponses[1]
                .Content
                .ReadFromJsonAsync<PagedResult<SessionChainSummary>>(cancellationToken: TestContext.Current.CancellationToken);

        result1.Should().NotBeNull();
        result2.Should().NotBeNull();

        result1!.Items.Should().Contain(x =>
            x.IsCurrentDevice &&
            x.ActiveSessionId != null &&
            !x.IsRevoked);

        result2!.Items.Should().Contain(x =>
            x.IsCurrentDevice &&
            x.ActiveSessionId != null &&
            !x.IsRevoked);
    }

    [Fact]
    public async Task ConcurrentLogin_WithSamePreviewReceipt_ShouldNotAllowReceiptToBeConsumedTwice()
    {
        _factory.Clock.Reset();

        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var device = $"preview-concurrent-{Guid.NewGuid():N}";

        using var previewClient = CreateClient(device);

        var preview = await TryLoginAsync(
            previewClient,
            user.Identifier,
            user.Secret);

        preview.IsSuccess.Should().BeTrue();
        preview.PreviewReceipt.Should().NotBeNullOrWhiteSpace();

        var receipt = preview.PreviewReceipt!;

        using var client1 = CreateClient(device);
        using var client2 = CreateClient(device);

        var responses = await Task.WhenAll(
            LoginWithPreviewReceiptAsync(
                client1,
                user.Identifier,
                user.Secret,
                receipt),

            LoginWithPreviewReceiptAsync(
                client2,
                user.Identifier,
                user.Secret,
                receipt));

        responses.Should().OnlyContain(
            x => x.StatusCode == HttpStatusCode.Found);

        using var replayClient = CreateClient(device);

        var replay = await LoginWithPreviewReceiptAsync(
            replayClient,
            user.Identifier,
            "wrong-password",
            receipt);

        replay.Headers
            .TryGetValues("Set-Cookie", out _)
            .Should().BeFalse();

        var failureState = await TryLoginAsync(
            replayClient,
            user.Identifier,
            "another-wrong-password");

        failureState.IsSuccess.Should().BeFalse();
        failureState.Reason.Should().Be(AuthFailureReason.InvalidCredentials);
        failureState.RemainingAttempts.Should().BeNull();
        failureState.LockoutUntilUtc.Should().BeNull();
    }

    [Fact]
    public async Task HybridLogin_WithSessionCookieAndBearerToken_ShouldValidate()
    {
        using var factory = AuthServerFactory.Create(options =>
        {
            options.AuthMode = UAuthMode.Hybrid;
            options.GrantDelivery.Session.Mode = GrantDeliveryMode.Cookie;
            options.GrantDelivery.AccessToken.Mode = GrantDeliveryMode.Header;
            options.GrantDelivery.RefreshToken.Mode = GrantDeliveryMode.Cookie;
        });

        var ct = TestContext.Current.CancellationToken;

        var user = await factory.CreateLoginUserAsync(ct: ct);

        var deviceId = $"hybrid-regression-{Guid.NewGuid():N}";

        using var client = CreateClient(factory, deviceId);

        client.DefaultRequestHeaders.Add("X-UDID", deviceId);

        client.DefaultRequestHeaders.Add(
            "X-UAuth-ApplicationProfile", "BlazorWasm");

        client.DefaultRequestHeaders.Add(
            "X-Requested-With", "UAuth");

        using var content = new FormUrlEncodedContent(
            new Dictionary<string, string>
            {
                ["Identifier"] = user.Identifier,
                ["Secret"] = user.Secret,
                ["__uauth_response_mode"] = "fetch"
            });

        using var login = await CsrfTestClient.PostAsync(
            client,
            "/auth/login",
            content);

        login.StatusCode.Should().Be(HttpStatusCode.OK);

        login.Headers.GetValues("X-UAuth-Access-Format")
            .Single().Should().Be("opaque");

        var accessToken = login.Headers
            .GetValues("uat")
            .Single();

        accessToken.Should().StartWith("Bearer ");

        var sessionCookie = GetSessionCookie(login);

        sessionCookie.Should().NotBeNullOrWhiteSpace();

        client.DefaultRequestHeaders.Add(
            "Cookie", sessionCookie);

        client.DefaultRequestHeaders.Authorization =
            System.Net.Http.Headers.AuthenticationHeaderValue
                .Parse(accessToken);

        using var validation = await CsrfTestClient.PostAsync(
            client,
            "/auth/validate");

        validation.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await validation.Content
            .ReadFromJsonAsync<AuthValidationResult>(
                cancellationToken: ct);

        result.Should().NotBeNull();
        result!.IsValid.Should().BeTrue();
        result.State.Should().Be(SessionState.Active);
        result.Snapshot.Should().NotBeNull();
        result.Snapshot!.Identity.UserKey.Should().Be(user.UserKey);
    }


    private static AuthServerFactory CreateDetailedFailureFactory()
    {
        return AuthServerFactory.Create(options =>
        {
            options.Login.IncludeFailureDetails = true;
        });
    }

    private HttpClient CreateClient(string deviceId = "test-device-1234567890123456")
    {
        var client = _factory.CreateClient(
            new WebApplicationFactoryClientOptions
            {
                AllowAutoRedirect = false,
                HandleCookies = false
            });

        client.DefaultRequestHeaders.Add(
            "Origin",
            "https://localhost:6130");

        client.DefaultRequestHeaders.Add(
            "X-UDID",
            deviceId);

        return client;
    }

    private static HttpClient CreateClient(AuthServerFactory factory, string deviceId)
    {
        var client = factory.CreateClient(
            new WebApplicationFactoryClientOptions
            {
                AllowAutoRedirect = false,
                HandleCookies = false
            });

        client.DefaultRequestHeaders.Add("Origin", "https://localhost:6130");
        client.DefaultRequestHeaders.Add("X-UDID", deviceId);

        return client;
    }

    private static Task<HttpResponseMessage> LoginAsync(HttpClient client, string identifier, string secret)
    {
        return CsrfTestClient.PostJsonAsync(client,
            LoginEndpoint,
            new
            {
                identifier,
                secret
            });
    }

    private static async Task<TryLoginResult> TryLoginAsync(HttpClient client, string identifier, string secret)
    {
        var response = await CsrfTestClient.PostJsonAsync(client,
            "auth/try-login",
            new LoginRequest
            {
                Identifier = identifier,
                Secret = secret
            });

        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content.ReadFromJsonAsync<TryLoginResult>();

        result.Should().NotBeNull();

        return result!;
    }

    private static Task<HttpResponseMessage> LoginWithPreviewReceiptAsync(HttpClient client, string identifier, string secret, string previewReceipt)
    {
        return CsrfTestClient.PostJsonAsync(client, "/auth/login", new
        {
            identifier,
            secret,
            previewReceipt
        });
    }

    private static string GetSessionCookie(HttpResponseMessage response)
    {
        response.Headers.TryGetValues("Set-Cookie", out var cookies).Should().BeTrue();
        cookies.Should().NotBeNullOrEmpty();

        return cookies!.First();
    }
}
