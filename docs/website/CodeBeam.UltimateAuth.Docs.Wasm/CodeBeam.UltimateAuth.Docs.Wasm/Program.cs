using CodeBeam.UltimateAuth.Docs.Shared;
using CodeBeam.UltimateAuth.Docs.Wasm;
using CodeBeam.UltimateAuth.Docs.Wasm.Articles;
using CodeBeam.UltimateAuth.Docs.Wasm.Client.Articles;
using CodeBeam.UltimateAuth.Docs.Wasm.Client.Documentation;
using CodeBeam.UltimateAuth.Docs.Wasm.Client.Pages;
using CodeBeam.UltimateAuth.Docs.Wasm.Components;
using CodeBeam.UltimateAuth.Docs.Wasm.Documentation;
using Microsoft.AspNetCore.Components;
using MudBlazor.Services;
using MudExtensions.Services;
using System.Text.Json;
using System.Xml.Linq;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorComponents()
    .AddInteractiveWebAssemblyComponents();

builder.Services.AddMudServices();
builder.Services.AddMudExtensions();

builder.Services.AddHttpClient();

builder.Services.AddScoped<HttpClient>(sp =>
{
    var navigation = sp.GetRequiredService<NavigationManager>();

    return new HttpClient
    {
        BaseAddress = new Uri(navigation.BaseUri)
    };
});

builder.Services.AddScoped<DocsPageState>();
builder.Services.AddScoped<DocumentationContentProvider>();
builder.Services.AddSingleton<ArticleStore>();
builder.Services.AddSingleton<IArticleSource>(sp => sp.GetRequiredService<ArticleStore>());

var app = builder.Build();

if (app.Environment.IsDevelopment())
{

}
else
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
    app.UseHsts();
}
app.UseHttpsRedirection();

app.UseDocumentationStorage();

var articles = app.Services.GetRequiredService<ArticleStore>();
articles.Map(app);

app.UseRouting();

app.UseAntiforgery();

app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);

app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveWebAssemblyRenderMode()
    .AddAdditionalAssemblies(typeof(CodeBeam.UltimateAuth.Docs.Wasm.Client._Imports).Assembly);

app.MapGet("/sitemap.xml", async (CancellationToken ct) =>
{
    const string baseUrl = ArticleContent.SiteUrl;
    XNamespace ns = "http://www.sitemaps.org/schemas/sitemap/0.9";
    var urls = new Dictionary<string, DateOnly?>
    {
        [$"{baseUrl}/"] = null,
        [$"{baseUrl}/docs"] = null,
        [$"{baseUrl}/articles"] = null
    };

    foreach (var article in await articles.GetPublishedAsync(ct))
        urls[article.CanonicalUrl] = article.UpdatedAt ?? article.PublishedAt;

    await AddDocumentationUrlsAsync(urls, ct);

    var document = new XDocument(
        new XDeclaration("1.0", "UTF-8", null),
        new XElement(ns + "urlset", urls.Select(entry =>
            new XElement(ns + "url", new XElement(ns + "loc", entry.Key),
                entry.Value is { } lastModified
                    ? new XElement(ns + "lastmod", lastModified.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture))
                    : null))));

    return Results.Text(document.ToString(), "application/xml");
});

app.Run();

async Task AddDocumentationUrlsAsync(Dictionary<string, DateOnly?> urls, CancellationToken ct)
{
    const string baseUrl = ArticleContent.SiteUrl;
    var storagePath =
        DocumentationStoragePathResolver.Resolve(app);

    var manifestPath = Path.Combine(
        storagePath,
        "versions.json");

    if (!File.Exists(manifestPath))
        return;

    await using var manifestStream =
        File.OpenRead(manifestPath);

    var manifest =
        await JsonSerializer.DeserializeAsync
            <DocumentationVersionManifest>(
                manifestStream,
                DocumentationJson.Options,
                ct);

    if (manifest is null)
        return;

    DocumentationVersionManifestValidator.Validate(manifest);

    var version = manifest.GetLatestStable() ?? manifest.GetPreview();

    if (version is null)
        return;

    var bundleDirectory = DocumentationBundlePath.GetDirectory(storagePath, version);

    var indexPath = Path.Combine(bundleDirectory, "docs", "docs-index.json");

    if (!File.Exists(indexPath))
        return;

    await using var indexStream =
        File.OpenRead(indexPath);

    var pages =
        await JsonSerializer.DeserializeAsync
            <List<DocIndexEntry>>(
                indexStream,
                DocumentationJson.Options,
                ct) ?? [];

    if (version.HasApiReference)
        urls[$"{baseUrl}/api"] = null;

    foreach (var page in pages.Where(x => !string.IsNullOrWhiteSpace(x.Slug)))
        urls[$"{baseUrl}/docs/{page.Slug.Trim('/')}"] = null;
}
