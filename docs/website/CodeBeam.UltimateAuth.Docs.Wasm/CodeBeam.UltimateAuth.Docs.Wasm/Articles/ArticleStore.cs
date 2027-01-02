using CodeBeam.UltimateAuth.Docs.Shared;
using CodeBeam.UltimateAuth.Docs.Wasm.Client.Articles;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.Extensions.FileProviders;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.Docs.Wasm.Articles;

internal sealed class ArticleStore(IWebHostEnvironment environment) : IArticleSource
{
    private readonly string _published = Path.Combine(AppContext.BaseDirectory, ArticleContent.DirectoryName);
    private readonly string _preview = Path.Combine(AppContext.BaseDirectory, ArticleContent.PreviewDirectory);

    private string ActiveDirectory =>
        environment.IsDevelopment() && File.Exists(Path.Combine(_preview, "index.json")) ? _preview : _published;

    public async Task<ArticleSummary[]> GetIndexAsync(CancellationToken ct = default) =>
        await ReadAsync<ArticleSummary[]>(Path.Combine(ActiveDirectory, "index.json"), ct) ?? [];

    public async Task<ArticleSummary[]> GetPublishedAsync(CancellationToken ct) =>
        await ReadAsync<ArticleSummary[]>(Path.Combine(_published, "index.json"), ct) ?? [];

    public Task<ArticlePage?> GetPageAsync(string slug, CancellationToken ct = default) =>
        ArticleContent.IsSlug(slug)
            ? ReadAsync<ArticlePage>(Path.Combine(ActiveDirectory, "pages", slug + ".json"), ct)
            : Task.FromResult<ArticlePage?>(null);

    public void Map(WebApplication app)
    {
        app.MapGet(ArticleContent.DataPath + "/index.json", () => FileResult(ActiveDirectory, "index.json", "application/json"));
        app.MapGet(ArticleContent.DataPath + "/search.json", () => FileResult(ActiveDirectory, "search.json", "application/json"));
        app.MapGet(ArticleContent.DataPath + "/pages/{slug}.json", (string slug) =>
            ArticleContent.IsSlug(slug)
                ? FileResult(ActiveDirectory, $"pages/{slug}.json", "application/json")
                : Results.NotFound());
        app.MapGet("/articles/feed.xml", () => FileResult(_published, "feed.xml", "application/rss+xml"));

        var assets = Path.Combine(ActiveDirectory, "assets");
        if (!Directory.Exists(assets))
            return;

        var types = new FileExtensionContentTypeProvider();
        types.Mappings[".avif"] = "image/avif";
        var files = new PhysicalFileProvider(assets);
        app.Lifetime.ApplicationStopped.Register(files.Dispose);
        app.UseStaticFiles(new StaticFileOptions
        {
            RequestPath = ArticleContent.DataPath + "/assets",
            FileProvider = files,
            ContentTypeProvider = types,
            OnPrepareResponse = context =>
            {
                // Directly opened SVG diagrams need inline styles for rendering.
                // Keep scripts, network resources and same-origin access blocked by the asset sandbox.
                var response = context.Context.Response;
                response.Headers.ContentSecurityPolicy =
                    string.Equals(response.ContentType, "image/svg+xml", StringComparison.OrdinalIgnoreCase)
                        ? "sandbox; default-src 'none'; style-src 'unsafe-inline'"
                        : "sandbox; default-src 'none'";
                response.Headers.XContentTypeOptions = "nosniff";
            }
        });
    }

    private static IResult FileResult(string directory, string file, string contentType)
    {
        var path = Path.Combine(directory, file);
        return File.Exists(path) ? Results.File(path, contentType) : Results.NotFound();
    }

    private static async Task<T?> ReadAsync<T>(string file, CancellationToken ct)
    {
        if (!File.Exists(file))
            return default;

        await using var stream = File.OpenRead(file);
        return await JsonSerializer.DeserializeAsync<T>(stream, DocumentationJson.Options, ct);
    }
}
