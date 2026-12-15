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

var cancellationToken = cancellationSource.Token;

try
{
    var options = DocsBuildOptions.Parse(args);

    Console.WriteLine($"Solution root: {options.SolutionRoot}");
    Console.WriteLine($"Source directory: {options.SourceDirectory}");

    var builder = new MarkdownDocumentationBuilder();

    if (!options.IsVersioned)
    {
        Console.WriteLine("Build mode: Legacy");

        await builder.BuildAsync(options.SourceDirectory, options.OutputDirectory, cancellationToken);
    }
    else
    {
        Console.WriteLine("Build mode: Versioned");

        var releaseVersion = options.ReleaseVersion!;
        var documentationId = options.DocumentationId!;

        Console.WriteLine($"Release version: {releaseVersion}");
        Console.WriteLine($"Documentation ID: {documentationId}");

        IReadOnlyList<ApiProject> apiProjects = [];

        IReadOnlyList<ApiMetadataResult> apiMetadata = [];

        if (options.IncludeApiReference)
        {
            var catalog = await ApiPackageCatalog.LoadAsync(options.ApiCatalogPath, cancellationToken);

            var discovery = new ApiProjectDiscovery();

            apiProjects = await discovery.DiscoverAsync(options.SolutionRoot, catalog, cancellationToken);

            var extractor = new DocfxMetadataExtractor();

            apiMetadata = await extractor.ExtractAsync(
                options.SolutionRoot,
                options.ApiWorkspaceDirectory,
                apiProjects,
                cancellationToken);

            Console.WriteLine($"Discovered {apiProjects.Count} API projects.");

            Console.WriteLine($"Generated metadata for {apiMetadata.Count} target frameworks.");
        }

        var version = new DocumentationVersion
        {
            Id = documentationId,
            ReleaseVersion = releaseVersion,
            Channel = DocumentationVersionPolicy.GetChannel(releaseVersion),
            ReleaseCommitSha = options.ReleaseCommitSha!,
            DocumentationCommitSha = options.DocumentationCommitSha!,
            PublishedAt = DateTimeOffset.UtcNow,
            TargetFrameworks = [],
            HasApiReference = false
        };

        var manifestStore = new DocumentationManifestStore(options.OutputDirectory);

        var manifest = await manifestStore.LoadAsync(cancellationToken);

        var updatedManifest = DocumentationVersionManifestUpdater.Upsert(manifest, version);

        var versionDirectory = Path.Combine(options.OutputDirectory, documentationId);

        var markdownOutputDirectory = Path.Combine(versionDirectory, "docs");

        await builder.BuildAsync(options.SourceDirectory, markdownOutputDirectory, cancellationToken);
        await manifestStore.SaveAsync(updatedManifest, cancellationToken);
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
