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

    private sealed record ObservedRequest(
        HttpMethod Method, string Path, string? Cookie, string? Authorization, string? Session, string? Antiforgery);

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public List<ObservedRequest> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            Requests.Add(new ObservedRequest(
                request.Method, path, Read("Cookie"), Read("Authorization"), Read("uas"), Read(AntiforgeryHeader)));

            var response = new HttpResponseMessage(HttpStatusCode.OK);
            if (path == "/probe/token")
            {
                response.Content = JsonContent.Create(new { requestToken = "issued-token", headerName = AntiforgeryHeader, formFieldName = "csrf" });
                response.Headers.Add("Set-Cookie", $"{AntiforgeryCookie}; Path=/; HttpOnly");
            }

            return Task.FromResult(response);

            string? Read(string name) => request.Headers.TryGetValues(name, out var values) ? Assert.Single(values) : null;
        }
    }
}
