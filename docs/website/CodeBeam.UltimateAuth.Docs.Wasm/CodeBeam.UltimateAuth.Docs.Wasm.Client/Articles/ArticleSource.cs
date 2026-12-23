using CodeBeam.UltimateAuth.Docs.Shared;
using System.Net;
using System.Net.Http.Json;

namespace CodeBeam.UltimateAuth.Docs.Wasm.Client.Articles;

public interface IArticleSource
{
    Task<ArticleSummary[]> GetIndexAsync(CancellationToken ct = default);
    Task<ArticlePage?> GetPageAsync(string slug, CancellationToken ct = default);
}

internal sealed class HttpArticleSource(HttpClient http) : IArticleSource
{
    public async Task<ArticleSummary[]> GetIndexAsync(CancellationToken ct = default) =>
        await http.GetFromJsonAsync<ArticleSummary[]>(ArticleContent.DataPath + "/index.json", ct) ?? [];

    public async Task<ArticlePage?> GetPageAsync(string slug, CancellationToken ct = default)
    {
        if (!ArticleContent.IsSlug(slug))
            return null;

        using var response = await http.GetAsync($"{ArticleContent.DataPath}/pages/{slug}.json", ct);
        if (response.StatusCode == HttpStatusCode.NotFound)
            return null;

        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<ArticlePage>(cancellationToken: ct);
    }
}
