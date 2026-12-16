using CodeBeam.UltimateAuth.Docs.Shared;
using CodeBeam.UltimateAuth.DocsBuilder.Api;
using CodeBeam.UltimateAuth.DocsBuilder.Configuration;
using CodeBeam.UltimateAuth.DocsBuilder.Markdown;
using CodeBeam.UltimateAuth.DocsBuilder.Versioning;

Console.WriteLine("=== DocsBuilder START ===");

using var cancellationSource = new CancellationTokenSource();

Console.CancelKeyPress += (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    cancellationSource.Cancel();
};

var ct = cancellationSource.Token;

try
{
    var options = DocsBuildOptions.Parse(args);

    Console.WriteLine($"Builder root: {options.SolutionRoot}");
    Console.WriteLine($"Release root: {options.ReleaseRoot}");
    Console.WriteLine($"Documentation source: {options.SourceDirectory}");
    Console.WriteLine($"Output directory: {options.OutputDirectory}");

    var builder = new MarkdownDocumentationBuilder();

    if (!options.IsVersioned)
    {
        Console.WriteLine("Build mode: Legacy");

        await builder.BuildAsync(options.SourceDirectory, options.OutputDirectory, ct);
    }
    else
    {
        Console.WriteLine("Build mode: Versioned");

        var revisionValidator = new DocumentationRevisionValidator();
        await revisionValidator.ValidateAsync(options, ct);

        var releaseVersion = options.ReleaseVersion!;
        var documentationId = options.DocumentationId!;

        Console.WriteLine($"Release version: {releaseVersion}");
        Console.WriteLine($"Documentation ID: {documentationId}");

        var manifestStore = new DocumentationManifestStore(options.OutputDirectory);
        var manifest = await manifestStore.LoadAsync(ct);

        var versionDirectory = Path.Combine(options.OutputDirectory, documentationId);
        var markdownOutputDirectory = Path.Combine(versionDirectory, "docs");
        var apiOutputDirectory = Path.Combine(versionDirectory, "api");

        ApiReferenceIndex? apiIndex = null;

        if (options.IncludeApiReference)
        {
            var catalog = await ApiPackageCatalog.LoadAsync(options.ApiCatalogPath, ct);

            var discovery = new ApiProjectDiscovery();
            var apiProjects = await discovery.DiscoverAsync(options.ReleaseRoot, catalog, ct);

            var extractor = new DocfxMetadataExtractor();
            var apiMetadata = await extractor.ExtractAsync(options.SolutionRoot, options.ReleaseRoot, options.ApiWorkspaceDirectory, apiProjects, ct);

            var apiBuilder = new ApiReferenceBuilder();
            apiIndex = await apiBuilder.BuildAsync(apiOutputDirectory, options.DocumentationId!, apiProjects, apiMetadata, ct);
        }

        var previousVersion = manifest.Versions.FirstOrDefault(x => x.Id == documentationId);

        var preserveApiReference = apiIndex is null && previousVersion?.HasApiReference == true;

        if (preserveApiReference &&
            !string.Equals(previousVersion!.ReleaseVersion, releaseVersion, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("A new release requires API reference regeneration.");
        }

        if (preserveApiReference &&
            !string.Equals(previousVersion!.ReleaseCommitSha, options.ReleaseCommitSha, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("API reference cannot be preserved across release revisions.");
        }

        if (preserveApiReference && !File.Exists(Path.Combine(apiOutputDirectory, "index.json")))
        {
            throw new InvalidOperationException("The existing API reference index is missing.");
        }

        var version = new DocumentationVersion
        {
            Id = documentationId,
            ReleaseVersion = releaseVersion,
            Channel = DocumentationVersionPolicy.GetChannel(releaseVersion),
            ReleaseCommitSha = options.ReleaseCommitSha!,
            DocumentationCommitSha = options.DocumentationCommitSha!,
            PublishedAt = DateTimeOffset.UtcNow,
            TargetFrameworks = apiIndex?.TargetFrameworks
                ?? (preserveApiReference
                    ? previousVersion!.TargetFrameworks
                    : []),
            HasApiReference = apiIndex is not null || preserveApiReference
        };

        var updatedManifest = DocumentationVersionManifestUpdater.Upsert(manifest, version);

        await builder.BuildAsync(options.SourceDirectory, markdownOutputDirectory, ct);
        await manifestStore.SaveAsync(updatedManifest, ct);
    }

    Console.WriteLine("Docs build completed.");

    return 0;
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine("Docs build cancelled.");

    return 130;
}
catch (Exception exception)
{
    Console.Error.WriteLine("Docs build failed.");

    Console.Error.WriteLine(exception);

    return 1;
}
