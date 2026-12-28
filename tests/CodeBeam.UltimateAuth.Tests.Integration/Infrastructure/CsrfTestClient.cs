using System.Net.Http.Json;

namespace CodeBeam.UltimateAuth.Tests.Integration.Infrastructure;

internal static class CsrfTestClient
{
    private sealed record TokenResponse(string RequestToken, string HeaderName, string FormFieldName);

    public static Task<HttpResponseMessage> PostJsonAsync<T>(
        HttpClient client,
        string url,
        T payload,
        string tokenUrl = "/auth/antiforgery/token")
        => SendAsync(client, url, JsonContent.Create(payload), tokenUrl, CancellationToken.None);

    public static Task<HttpResponseMessage> PostJsonAsync<T>(
        HttpClient client,
        string url,
        T payload,
        CancellationToken ct,
        string tokenUrl = "/auth/antiforgery/token")
        => SendAsync(client, url, JsonContent.Create(payload), tokenUrl, ct);

    public static Task<HttpResponseMessage> PostAsync(
        HttpClient client,
        string url,
        HttpContent? content = null,
        string tokenUrl = "/auth/antiforgery/token")
        => SendAsync(client, url, content, tokenUrl, CancellationToken.None);

    public static Task<HttpResponseMessage> PostAsync(
        HttpClient client,
        string url,
        CancellationToken ct,
        HttpContent? content = null,
        string tokenUrl = "/auth/antiforgery/token")
        => SendAsync(client, url, content, tokenUrl, ct);

    private static async Task<HttpResponseMessage> SendAsync(
        HttpClient client,
        string url,
        HttpContent? content,
        string tokenUrl,
        CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = content };
        using var tokenResponse = await client.GetAsync(tokenUrl, ct);

        var token = await ReadTokenAsync(tokenResponse, ct);

        var antiforgeryCookie = tokenResponse.Headers
            .GetValues("Set-Cookie")
            .Select(value => value.Split(';', 2)[0])
            .FirstOrDefault(value =>
                value.TrimStart().StartsWith(
                    ".AspNetCore.Antiforgery.",
                    StringComparison.OrdinalIgnoreCase));

        if (string.IsNullOrWhiteSpace(antiforgeryCookie))
        {
            throw new InvalidOperationException(
                "Antiforgery cookie was not issued.");
        }

        request.Headers.TryAddWithoutValidation(
            token.HeaderName,
            token.RequestToken);

        // Preserve existing manually managed session cookies.
        var existingCookies = client.DefaultRequestHeaders.TryGetValues(
            "Cookie",
            out var values)
            ? string.Join("; ", values)
            : string.Empty;

        request.Headers.TryAddWithoutValidation("Cookie", AppendAntiforgeryCookie(existingCookies, antiforgeryCookie));

        return await client.SendAsync(request, ct);
    }

    public static async Task<HttpResponseMessage> SendAsync(HttpClient client, HttpRequestMessage request, string tokenUrl = "/auth/antiforgery/token")
    {
        using var tokenRequest = new HttpRequestMessage(
            HttpMethod.Get,
            tokenUrl);

        // Preserve the authentication context of the original request.
        CopyHeader("Authorization");
        CopyHeader("uas");
        CopyHeader("Cookie");

        using var tokenResponse = await client.SendAsync(tokenRequest);

        var token = await ReadTokenAsync(tokenResponse, CancellationToken.None);

        request.Headers.Remove(token.HeaderName);

        request.Headers.TryAddWithoutValidation(
            token.HeaderName,
            token.RequestToken);

        var antiforgeryCookie = tokenResponse.Headers
            .GetValues("Set-Cookie")
            .Select(x => x.Split(';', 2)[0])
            .First(x => x.StartsWith(
                ".AspNetCore.Antiforgery.",
                StringComparison.OrdinalIgnoreCase));

        var existingCookies =
            request.Headers.TryGetValues("Cookie", out var requestCookies)
                ? string.Join("; ", requestCookies)
                : client.DefaultRequestHeaders.TryGetValues(
                    "Cookie", out var clientCookies)
                    ? string.Join("; ", clientCookies)
                    : string.Empty;

        request.Headers.Remove("Cookie");

        request.Headers.TryAddWithoutValidation("Cookie", AppendAntiforgeryCookie(existingCookies, antiforgeryCookie));

        return await client.SendAsync(request);

        void CopyHeader(string name)
        {
            if (request.Headers.TryGetValues(name, out var values))
            {
                tokenRequest.Headers.TryAddWithoutValidation(
                    name,
                    values);
            }
        }
    }

    private static async Task<TokenResponse> ReadTokenAsync(HttpResponseMessage tokenResponse, CancellationToken ct)
    {
        tokenResponse.EnsureSuccessStatusCode();

        var token = await tokenResponse.Content
            .ReadFromJsonAsync<TokenResponse>(cancellationToken: ct);

        if (token is null ||
            string.IsNullOrWhiteSpace(token.RequestToken) ||
            string.IsNullOrWhiteSpace(token.HeaderName))
        {
            throw new InvalidOperationException(
                "Invalid antiforgery token response.");
        }

        return token;
    }

    private static string AppendAntiforgeryCookie(string existingCookies, string antiforgeryCookie)
        => string.IsNullOrWhiteSpace(existingCookies) ? antiforgeryCookie : $"{existingCookies}; {antiforgeryCookie}";
}
