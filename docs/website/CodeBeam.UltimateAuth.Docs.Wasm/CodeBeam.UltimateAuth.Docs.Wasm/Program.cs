using CodeBeam.UltimateAuth.Docs.Shared;
using CodeBeam.UltimateAuth.Docs.Wasm;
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

app.UseRouting();

app.UseAntiforgery();

app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);

app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveWebAssemblyRenderMode()
    .AddAdditionalAssemblies(typeof(CodeBeam.UltimateAuth.Docs.Wasm.Client._Imports).Assembly);

app.MapGet("/sitemap.xml", async (CancellationToken ct) =>
{
    var storagePath =
        DocumentationStoragePathResolver.Resolve(app);

    var manifestPath = Path.Combine(
        storagePath,
        "versions.json");

    if (!File.Exists(manifestPath))
        return Results.NotFound();

    await using var manifestStream =
        File.OpenRead(manifestPath);

    var manifest =
        await JsonSerializer.DeserializeAsync
            <DocumentationVersionManifest>(
                manifestStream,
                DocumentationJson.Options,
                ct);

    if (manifest is null)
        return Results.NotFound();

    DocumentationVersionManifestValidator.Validate(manifest);

    var version = manifest.GetLatestStable() ?? manifest.GetPreview();

    if (version is null)
        return Results.NotFound();

    var bundleDirectory = DocumentationBundlePath.GetDirectory(storagePath, version);

    var indexPath = Path.Combine(bundleDirectory, "docs", "docs-index.json");

    if (!File.Exists(indexPath))
        return Results.NotFound();

    await using var indexStream =
        File.OpenRead(indexPath);

    var pages =
        await JsonSerializer.DeserializeAsync
            <List<DocIndexEntry>>(
                indexStream,
                DocumentationJson.Options,
                ct) ?? [];

    const string baseUrl = "https://ultimateauth.com";

    XNamespace ns = "http://www.sitemaps.org/schemas/sitemap/0.9";

    var urls = new List<string>
    {
        $"{baseUrl}/",
        $"{baseUrl}/docs"
    };

    if (version.HasApiReference)
    {
        urls.Add($"{baseUrl}/api");
    }

    urls.AddRange(
        pages
            .Where(x => !string.IsNullOrWhiteSpace(x.Slug))
            .Select(x =>
                $"{baseUrl}/docs/{x.Slug.Trim('/')}"));

    var document = new XDocument(
        new XDeclaration("1.0", "UTF-8", null),
        new XElement(
            ns + "urlset",
            urls.Distinct().Select(url =>
                new XElement(
                    ns + "url",
                    new XElement(ns + "loc", url)))));

    return Results.Text(document.ToString(), "application/xml");
});

app.Run();
