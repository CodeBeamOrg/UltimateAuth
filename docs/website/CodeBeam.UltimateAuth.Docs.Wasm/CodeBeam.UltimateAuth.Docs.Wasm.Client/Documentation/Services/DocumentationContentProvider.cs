using CodeBeam.UltimateAuth.Docs.Shared;
using System.Net;
using System.Net.Http.Json;

namespace CodeBeam.UltimateAuth.Docs.Wasm.Client.Documentation;

public sealed class DocumentationContentProvider
{
    private readonly HttpClient _http;

    private readonly SemaphoreSlim _manifestLock = new(1, 1);

    private DocumentationVersionManifest? _manifest;

    public DocumentationContentProvider(HttpClient http)
    {
        _http = http;
    }

    public async Task<DocumentationVersionManifest> GetManifestAsync(CancellationToken ct = default)
    {
        if (_manifest is not null)
            return _manifest;

        await _manifestLock.WaitAsync(ct);

        try
        {
            if (_manifest is not null)
                return _manifest;

            var manifest = await GetJsonAsync<DocumentationVersionManifest>("documentation/versions.json", ct);

            manifest ??= new DocumentationVersionManifest();

            DocumentationVersionManifestValidator.Validate(manifest);

            _manifest = manifest;

            return manifest;
        }
        finally
        {
            _manifestLock.Release();
        }
    }

    public async Task<DocumentationVersion?> ResolveVersionAsync(string? versionId, CancellationToken ct = default)
    {
        var manifest = await GetManifestAsync(ct);

        if (DocumentationRoutes.IsLatest(versionId))
        {
            return manifest.GetLatestStable() ?? manifest.GetPreview();
        }

        return manifest.Resolve(versionId);
    }

    public async Task<DocumentationPage?> GetPageAsync(string? versionId, string slug, CancellationToken ct = default)
    {
        var root = await ResolveGuidesRootAsync(versionId, ct);

        if (root is null)
            return null;

        var safeSlug = NormalizeSlug(slug);

        return await GetJsonAsync<DocumentationPage>($"{root}/{safeSlug}.json", ct);
    }

    public async Task<IReadOnlyList<DocumentationIndexItem>> GetGuidesIndexAsync(string? versionId, CancellationToken ct = default)
    {
        var root = await ResolveGuidesRootAsync(versionId, ct);

        if (root is null)
            return [];

        return await GetJsonAsync<List<DocumentationIndexItem>>($"{root}/docs-index.json", ct) ?? [];
    }

    public async Task<ApiReferenceIndex?> GetApiIndexAsync(string? versionId, CancellationToken ct = default)
    {
        var version = await ResolveVersionAsync(versionId, ct);

        if (version?.HasApiReference != true)
            return null;

        return await GetJsonAsync<ApiReferenceIndex>($"documentation/{version.Id}/api/index.json", ct);
    }

    public async Task<ApiTypeDocument?> GetApiTypeAsync(string? versionId, string typeId, CancellationToken ct = default)
    {
        if (typeId.Length != 64 || !typeId.All(Uri.IsHexDigit))
        {
            throw new ArgumentException("Invalid API type document ID.", nameof(typeId));
        }

        var version = await ResolveVersionAsync(versionId, ct);

        if (version?.HasApiReference != true)
            return null;

        return await GetJsonAsync<ApiTypeDocument>($"documentation/{version.Id}/api/types/{typeId}.json", ct);
    }

    private async Task<string?> ResolveGuidesRootAsync(string? versionId, CancellationToken ct)
    {
        var version = await ResolveVersionAsync(versionId, ct);

        if (version is not null)
        {
            return $"documentation/{version.Id}/docs";
        }

        var manifest = await GetManifestAsync(ct);

        if (manifest.Versions.Count == 0 && DocumentationRoutes.IsLatest(versionId))
        {
            return "docs";
        }

        return null;
    }

    private async Task<T?> GetJsonAsync<T>(string path, CancellationToken ct) where T : class
    {
        using var response = await _http.GetAsync(path, ct);

        if (response.StatusCode == HttpStatusCode.NotFound)
            return null;

        response.EnsureSuccessStatusCode();

        return await response.Content.ReadFromJsonAsync<T>(DocumentationJson.Options, ct);
    }

    private static string NormalizeSlug(string slug)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(slug);

        var segments = slug.Trim('/').Split('/');

        if (segments.Any(x =>
            string.IsNullOrWhiteSpace(x) ||
            x is "." or ".." ||
            x.Contains('\\') ||
            x.Contains('%')))
        {
            throw new ArgumentException("Invalid documentation slug.", nameof(slug));
        }

        return string.Join("/", segments.Select(Uri.EscapeDataString));
    }
}
