using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;
using System.Net;
using System.Net.Http.Json;

namespace CodeBeam.UltimateAuth.Tests.Integration.Infrastructure;

public sealed class CsrfTestClientTests
{
    private const string AntiforgeryCookie = ".AspNetCore.Antiforgery.probe=issued";
    private const string AntiforgeryHeader = "X-Test-Antiforgery";

    [Fact]
    public async Task ExplicitJsonPostMergesDefaultCookiesAndRawPostStaysRaw()
    {
        using var handler = new RecordingHandler();
        using var client = new HttpClient(handler, disposeHandler: false) { BaseAddress = new Uri("https://probe.test") };
        client.DefaultRequestHeaders.Add("Cookie", "session=default");

        using var raw = await client.PostAsync("/raw", content: null, TestContext.Current.CancellationToken);
        using var prepared = await CsrfTestClient.PostJsonAsync(client, "/prepared", new { value = 1 }, "/probe/token");

        Assert.Collection(handler.Requests,
            request => Assert.Equal(new ObservedRequest(HttpMethod.Post, "/raw", "session=default", null, null, null), request),
            request => Assert.Equal(new ObservedRequest(HttpMethod.Get, "/probe/token", "session=default", null, null, null), request),
            request => Assert.Equal(new ObservedRequest(HttpMethod.Post, "/prepared", $"session=default; {AntiforgeryCookie}", null, null, "issued-token"), request));
        Assert.Equal("session=default", Assert.Single(client.DefaultRequestHeaders.GetValues("Cookie")));
        Assert.False(client.DefaultRequestHeaders.Contains(AntiforgeryHeader));
    }

    [Fact]
    public async Task ExplicitRequestForwardsPerRequestCredentialsAndUsesItsCookie()
    {
        using var handler = new RecordingHandler();
        using var client = new HttpClient(handler, disposeHandler: false) { BaseAddress = new Uri("https://probe.test") };
        client.DefaultRequestHeaders.Add("Cookie", "session=default");
        using var request = new HttpRequestMessage(HttpMethod.Post, "/prepared");
        request.Headers.Add("Cookie", "session=request");
        request.Headers.Add("Authorization", "Bearer request-credential");
        request.Headers.Add("uas", "request-session");
        request.Headers.Add(AntiforgeryHeader, "old-token");

        using var response = await CsrfTestClient.SendAsync(client, request, "/probe/token");

        Assert.Collection(handler.Requests,
            observed => Assert.Equal(new ObservedRequest(HttpMethod.Get, "/probe/token", "session=request", "Bearer request-credential", "request-session", null), observed),
            observed => Assert.Equal(new ObservedRequest(HttpMethod.Post, "/prepared", $"session=request; {AntiforgeryCookie}", "Bearer request-credential", "request-session", "issued-token"), observed));
        Assert.Equal("session=default", Assert.Single(client.DefaultRequestHeaders.GetValues("Cookie")));
    }

    [Theory]
    [InlineData("/probe/token", 1)]
    [InlineData("/prepared", 2)]
    public async Task CancellationReachesBothLegsOfPreparedPost(string pauseAt, int requestCount)
    {
        var ct = TestContext.Current.CancellationToken;
        var limit = TimeSpan.FromSeconds(5);
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(ct);
        using var handler = new RecordingHandler(pauseAt);
        using var client = new HttpClient(handler, disposeHandler: false) { BaseAddress = new Uri("https://probe.test") };
        using var payload = new StringContent("test payload");
        var post = CsrfTestClient.PostAsync(client, "/prepared", cancellation.Token, payload, "/probe/token");
        Exception? failure = null;

        try
        {
            await handler.Paused.Task.WaitAsync(limit, ct);
            await cancellation.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => post.WaitAsync(limit, ct));

            Assert.Equal(requestCount, handler.Requests.Count);
            Assert.Equal(pauseAt, handler.Requests[^1].Path);
            await Assert.ThrowsAsync<ObjectDisposedException>(() => payload.ReadAsStringAsync(ct));
        }
        catch (Exception ex)
        {
            failure = ex;
            throw;
        }
        finally
        {
            if (failure is not null)
            {
                client.CancelPendingRequests();
                await TestOperation.DrainAsync(post, "prepared test POST", limit, failure);
                if (post.IsCompletedSuccessfully)
                    (await post).Dispose();
            }
        }
    }

    private sealed record ObservedRequest(
        HttpMethod Method, string Path, string? Cookie, string? Authorization, string? Session, string? Antiforgery);

    private sealed class RecordingHandler(string? pauseAt = null) : HttpMessageHandler
    {
        public List<ObservedRequest> Requests { get; } = [];
        public TaskCompletionSource Paused { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            Requests.Add(new ObservedRequest(
                request.Method, path, Read("Cookie"), Read("Authorization"), Read("uas"), Read(AntiforgeryHeader)));

            if (path == pauseAt)
            {
                Paused.TrySetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }

            var response = new HttpResponseMessage(HttpStatusCode.OK);
            if (path == "/probe/token")
            {
                response.Content = JsonContent.Create(new { requestToken = "issued-token", headerName = AntiforgeryHeader, formFieldName = "csrf" });
                response.Headers.Add("Set-Cookie", $"{AntiforgeryCookie}; Path=/; HttpOnly");
            }

            return response;

            string? Read(string name) => request.Headers.TryGetValues(name, out var values) ? Assert.Single(values) : null;
        }
    }
}
