using CodeBeam.UltimateAuth.Docs.Shared;
using CodeBeam.UltimateAuth.DocsBuilder.Api;
using CodeBeam.UltimateAuth.DocsBuilder.Configuration;
using CodeBeam.UltimateAuth.DocsBuilder.Infrastructure;
using CodeBeam.UltimateAuth.DocsBuilder.Markdown;
using CodeBeam.UltimateAuth.DocsBuilder.Versioning;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.DocsBuilder.Build;

internal sealed class DevelopmentDocumentationBuildService
{
    private readonly DevelopmentRevisionProvider _revisionProvider = new();

    private readonly MarkdownDocumentationBuilder _markdownBuilder = new();

    private readonly ApiProjectDiscovery _apiDiscovery = new();

    private readonly DocfxMetadataExtractor _metadataExtractor = new();

    private readonly ApiReferenceBuilder _apiBuilder = new();

    public async Task BuildAsync(DevelopmentBuildOptions options, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        Console.WriteLine("Generating development documentation...");

        var commitSha =
            await _revisionProvider.GetCommitShaAsync(
                options.SolutionRoot,
                ct);

        var releaseVersion =
            await _revisionProvider.GetVersionAsync(
                options.SolutionRoot,
                ct);

        var documentationId =
            DocumentationVersionPolicy.GetDocumentationId(
                releaseVersion);

        var versionDirectory = Path.Combine(
            options.OutputDirectory,
            documentationId);

        var guidesDirectory = Path.Combine(
            versionDirectory,
            "docs");

        var apiDirectory = Path.Combine(
            versionDirectory,
            "api");

        var manifestStore =
            new DocumentationManifestStore(
                options.OutputDirectory);

        var existingManifest =
            await manifestStore.LoadAsync(ct);

        var existingVersion =
            existingManifest.Resolve(documentationId);

        await _markdownBuilder.BuildAsync(
            options.SourceDirectory,
            guidesDirectory,
            ct);

        ApiReferenceIndex? apiIndex = null;

        string? apiCommitSha = null;

        if (options.IncludeApiReference)
        {
            apiIndex = await BuildApiReferenceAsync(
                options,
                documentationId,
                apiDirectory,
                ct);

            apiCommitSha = commitSha;
        }
        else if (
            existingVersion?.HasApiReference == true &&
            string.Equals(
                existingVersion.ReleaseVersion,
                releaseVersion,
                StringComparison.Ordinal))
        {
            apiIndex = await LoadExistingApiIndexAsync(
                apiDirectory,
                ct);

            if (apiIndex is not null)
            {
                apiCommitSha = existingVersion
                    .GetEffectiveApiReferenceCommitSha();
            }
        }

        var version = new DocumentationVersion
        {
            Id = documentationId,

            ReleaseVersion = releaseVersion,

            Channel = DocumentationChannel.Preview,

            ReleaseCommitSha = commitSha,

            DocumentationCommitSha = commitSha,

            ApiReferenceCommitSha = apiCommitSha,

            PublishedAt = DateTimeOffset.UtcNow,

            HasApiReference = apiIndex is not null,

            TargetFrameworks =
                apiIndex?.TargetFrameworks ?? []
        };

        var manifest = new DocumentationVersionManifest
        {
            Versions = [version]
        };

        DocumentationBundleValidator.Validate(
            versionDirectory,
            version);

        await manifestStore.SaveAsync(
            manifest,
            ct);

        Console.WriteLine(
            $"Development documentation generated: " +
            $"{releaseVersion}");

        Console.WriteLine(
            $"API reference available: " +
            $"{version.HasApiReference}");

        Console.WriteLine(
            $"Output: {options.OutputDirectory}");
    }

    private async Task<ApiReferenceIndex> BuildApiReferenceAsync(DevelopmentBuildOptions options, string documentationId, string outputDirectory, CancellationToken ct)
    {
        var catalog = await ApiPackageCatalog.LoadAsync(
            options.ApiCatalogPath,
            ct);

        var projects = await _apiDiscovery.DiscoverAsync(
            options.SolutionRoot,
            catalog,
            ct);

        var metadata = await _metadataExtractor.ExtractAsync(
            options.SolutionRoot,
            options.SolutionRoot,
            options.ApiWorkspaceDirectory,
            projects,
            ct);

        return await _apiBuilder.BuildAsync(
            outputDirectory,
            documentationId,
            projects,
            metadata,
            ct);
    }

    private static async Task<ApiReferenceIndex?> LoadExistingApiIndexAsync(string apiDirectory, CancellationToken ct)
    {
        var indexPath = Path.Combine(
            apiDirectory,
            "index.json");

        if (!File.Exists(indexPath))
            return null;

        await using var stream =
            File.OpenRead(indexPath);

        return await JsonSerializer
            .DeserializeAsync<ApiReferenceIndex>(
                stream,
                DocumentationJson.Options,
                ct);
    }
}
