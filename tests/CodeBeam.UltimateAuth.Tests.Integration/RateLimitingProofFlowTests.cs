using System.Diagnostics;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Credentials;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.RateLimiting;
using CodeBeam.UltimateAuth.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;

namespace CodeBeam.UltimateAuth.Tests.Integration;

public sealed class RateLimitingProofFlowTests
{
    private static readonly TimeSpan Window = TimeSpan.FromSeconds(2);

    [Fact]
    public async Task PkceCompletion_RejectedRequestPreservesAuthorizationProof()
    {
        using var factory = AuthServerFactory.Create(o =>
        { o.RateLimiting.Enabled = true; o.RateLimiting.Login = new() { PermitLimit = 1, Window = Window }; });
        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        using var client = Client(factory);
        static string Encode(byte[] value) => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var verifier = Encode(RandomNumberGenerator.GetBytes(32));
        using var authorize = await CsrfTestClient.PostAsync(client, "/auth/pkce/authorize", new FormUrlEncodedContent(new Dictionary<string, string>
        { ["code_challenge"] = Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))), ["challenge_method"] = "S256", ["redirect_uri"] = "/callback" }));
        Assert.Equal(HttpStatusCode.OK, authorize.StatusCode);
        var proof = await authorize.Content.ReadFromJsonAsync<PkceAuthorizeResponse>(cancellationToken: TestContext.Current.CancellationToken);
        Assert.NotNull(proof);
        // Malformed payload consumes request quota without supplying the valid authorization proof.
        using var malformed = await CsrfTestClient.PostAsync(client, "/auth/pkce/complete", new FormUrlEncodedContent(new Dictionary<string, string>()));
        Assert.Equal(HttpStatusCode.BadRequest, malformed.StatusCode);
        Task<HttpResponseMessage> Complete(CancellationToken ct) => CsrfTestClient.PostAsync(client, "/auth/pkce/complete", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["authorization_code"] = proof.AuthorizationCode,
            ["code_verifier"] = verifier,
            ["Identifier"] = user.Identifier,
            ["Secret"] = user.Secret,
            ["return_url"] = "/callback"
        }), ct: ct);
        using var rejected = await Complete(TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.TooManyRequests, rejected.StatusCode);
        Assert.False(rejected.Headers.Contains("Set-Cookie"));
        using var completed = await AfterReplenishment(Complete);
        Assert.NotEqual(HttpStatusCode.TooManyRequests, completed.StatusCode);
        Assert.True(completed.Headers.Contains("Set-Cookie"));
    }

    [Fact]
    public async Task Refresh_RejectedRequestPreservesRefreshToken_ThenSameTokenRotates()
    {
        using var factory = AuthServerFactory.Create(o =>
        { o.RateLimiting.Enabled = true; o.RateLimiting.Endpoints[UAuthEndpoint.Refresh] = new() { PermitLimit = 1, Window = Window }; });
        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        using var client = Client(factory);
        client.DefaultRequestHeaders.Add("X-UAuth-ApplicationProfile", "BlazorWasm");
        using var login = await CsrfTestClient.PostJsonAsync(client, "/auth/login", new { identifier = user.Identifier, secret = user.Secret });
        var cookies = Cookies(login);
        var session = cookies.Split("; ").Single(c => c.StartsWith($"{UAuthConstants.Cookies.SessionId}=", StringComparison.OrdinalIgnoreCase));
        var refresh = cookies.Split("; ").Single(c => c.StartsWith($"{UAuthConstants.Cookies.RefreshToken}=", StringComparison.OrdinalIgnoreCase)).Split('=', 2)[1];
        using var scope = factory.Services.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IRefreshTokenStoreFactory>().Create(TenantKey.Single);
        var hash = scope.ServiceProvider.GetRequiredService<ITokenHasher>().Hash(refresh);
        var before = await store.FindByHashAsync(hash, TestContext.Current.CancellationToken);
        Assert.NotNull(before);
        client.DefaultRequestHeaders.Add("Cookie", session);
        using var unauthorized = await CsrfTestClient.PostAsync(client, "/auth/refresh");
        Assert.Equal(HttpStatusCode.Unauthorized, unauthorized.StatusCode);
        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", cookies);
        using var rejected = await CsrfTestClient.PostAsync(client, "/auth/refresh", null);
        Assert.Equal(HttpStatusCode.TooManyRequests, rejected.StatusCode);
        Assert.False(rejected.Headers.Contains("Set-Cookie"));
        Assert.Equal(before, await store.FindByHashAsync(hash, TestContext.Current.CancellationToken));
        using var renewed = await AfterReplenishment(ct => CsrfTestClient.PostAsync(client, "/auth/refresh", ct: ct));
        Assert.Equal(HttpStatusCode.NoContent, renewed.StatusCode);
        Assert.True(renewed.Headers.Contains("Set-Cookie"));
        Assert.False((await store.FindByHashAsync(hash, TestContext.Current.CancellationToken))!.IsActive(factory.Clock.UtcNow));
    }

    [Fact]
    public async Task Recovery_RejectedRequestPreservesResetProof_ThenSameProofChangesPassword()
    {
        var notifier = new RecordingResetNotifier();
        using var factory = AuthServerFactory.Create(o =>
        { o.RateLimiting.Enabled = true; o.RateLimiting.Endpoints[UAuthEndpoint.CredentialResetCompleteAnonymous] = new() { PermitLimit = 1, Window = Window }; }, services =>
        { services.RemoveAll<ICredentialResetNotifier>(); services.AddSingleton<ICredentialResetNotifier>(notifier); });
        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        using var client = Client(factory);
        using var begin = await CsrfTestClient.PostJsonAsync(client, "/auth/me/credentials/reset/begin", new BeginResetCredentialRequest
        { Identifier = user.Identifier, CredentialType = CredentialType.Password, ResetCodeType = ResetCodeType.Token });
        Assert.Equal(HttpStatusCode.OK, begin.StatusCode);
        Assert.NotNull(notifier.Last);
        // Consume quota using an unknown account, never presenting the issued proof.
        using var quota = await CsrfTestClient.PostJsonAsync(client, "/auth/me/credentials/reset/complete", new CompleteResetCredentialRequest
        { Identifier = "unknown-account", CredentialType = CredentialType.Password, ResetToken = "invalid", NewSecret = "Changed-password-123!" });
        var request = new CompleteResetCredentialRequest
        { Identifier = user.Identifier, CredentialType = CredentialType.Password, ResetToken = notifier.Last.Token, NewSecret = "Changed-password-123!" };
        using var rejected = await CsrfTestClient.PostJsonAsync(client, "/auth/me/credentials/reset/complete", request);
        Assert.Equal(HttpStatusCode.TooManyRequests, rejected.StatusCode);
        using var completed = await AfterReplenishment(ct => CsrfTestClient.PostJsonAsync(client, "/auth/me/credentials/reset/complete", request, ct: ct));
        Assert.Equal(HttpStatusCode.OK, completed.StatusCode);
        using var login = await CsrfTestClient.PostJsonAsync(client, "/auth/login", new { identifier = user.Identifier, secret = request.NewSecret });
        Assert.True(login.Headers.Contains("Set-Cookie"));
    }

    [Fact]
    public async Task AuthenticatedUsersOnSameConnectionIpHaveIndependentValidationBudgets()
    {
        using var factory = AuthServerFactory.Create(o =>
        { o.RateLimiting.Enabled = true; o.RateLimiting.Endpoints[UAuthEndpoint.Validate] = new() { PermitLimit = 1 }; });
        using var first = Client(factory);
        using var second = Client(factory);
        foreach (var client in new[] { first, second })
        {
            var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
            using var login = await CsrfTestClient.PostJsonAsync(client, "/auth/login", new { identifier = user.Identifier, secret = user.Secret });
            client.DefaultRequestHeaders.Add("Cookie", Cookies(login));
            using var validation = await CsrfTestClient.PostAsync(client, "/auth/validate", null);
            Assert.Equal(HttpStatusCode.OK, validation.StatusCode);
            Assert.True((await validation.Content.ReadFromJsonAsync<AuthValidationResult>(cancellationToken: TestContext.Current.CancellationToken))!.IsValid);
            using var rejected = await CsrfTestClient.PostAsync(client, "/auth/validate");
            Assert.Equal(HttpStatusCode.TooManyRequests, rejected.StatusCode);
        }
    }

    private static async Task<HttpResponseMessage> AfterReplenishment(Func<CancellationToken, Task<HttpResponseMessage>> send)
    {
        // The native limiter heartbeat can run after the nominal replenishment window.
        var ct = TestContext.Current.CancellationToken;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        var elapsed = Stopwatch.StartNew();
        HttpStatusCode? lastStatus = null;
        string? retryAfter = null;
        try
        {
            while (true)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(100), deadline.Token);
                var response = await send(deadline.Token);
                if (response.StatusCode != HttpStatusCode.TooManyRequests)
                    return response;

                using (response)
                {
                    lastStatus = response.StatusCode;
                    retryAfter = response.Headers.RetryAfter?.ToString();
                }
            }
        }
        catch (OperationCanceledException ex) when (deadline.IsCancellationRequested && !ct.IsCancellationRequested)
        {
            throw new TimeoutException(
                $"Native limiter did not replenish after {elapsed.Elapsed}. Last status: {lastStatus}; Retry-After: {retryAfter}.", ex);
        }
    }

    private static HttpClient Client(AuthServerFactory factory)
        => factory.CreateManualCookieClient(
            deviceId: "rate-proof-device-1234567890",
            origin: AuthServerFactory.SampleClientOrigin);
    private static string Cookies(HttpResponseMessage response)
    {
        Assert.True(response.Headers.TryGetValues("Set-Cookie", out var cookies));
        return string.Join("; ", cookies!.Select(c => c.Split(';')[0]));
    }
    private sealed class RecordingResetNotifier : ICredentialResetNotifier
    {
        internal CredentialResetNotification? Last { get; private set; }
        public Task NotifyAsync(CredentialResetNotification notification, CancellationToken ct = default)
        { Last = notification; return Task.CompletedTask; }
    }
}
