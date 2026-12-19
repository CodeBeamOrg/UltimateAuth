using CodeBeam.UltimateAuth.Docs.Shared;
using CodeBeam.UltimateAuth.DocsBuilder.Api;
using CodeBeam.UltimateAuth.DocsBuilder.Configuration;
using CodeBeam.UltimateAuth.DocsBuilder.Infrastructure;
using CodeBeam.UltimateAuth.DocsBuilder.Markdown;
using CodeBeam.UltimateAuth.DocsBuilder.Versioning;

namespace CodeBeam.UltimateAuth.DocsBuilder.Build;

internal sealed class DocumentationBuildService
{
    private readonly DocumentationRevisionValidator _revisionValidator = new();

    private readonly MarkdownDocumentationBuilder _markdownBuilder = new();

    private readonly ApiProjectDiscovery _apiDiscovery = new();

    private readonly DocfxMetadataExtractor _metadataExtractor = new();

    private readonly ApiReferenceBuilder _apiBuilder = new();

    private readonly DocFxMetadataReader _metadataReader = new();

    private readonly ApiContractSnapshotBuilder _contractSnapshotBuilder = new();

    private readonly ApiContractValidator _contractValidator = new();

    private readonly ApiAssemblyBuilder _assemblyBuilder = new();

    private readonly ApiAssemblyContractValidator _assemblyContractValidator = new();

    public async Task BuildAsync(DocsBuildOptions options, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        await using var publicationLock = await DocumentationPublicationLock.AcquireAsync(options.OutputDirectory, ct);

        var manifestStore =
            new DocumentationManifestStore(
                options.OutputDirectory);

        var manifest = await manifestStore.LoadAsync(ct);

        DocumentationBuildGuard.Validate(options, manifest);

        var existingVersion =
            manifest.Resolve(options.DocumentationId);

        var existingVersionDirectory =
            existingVersion is null
                ? null
                : DocumentationBundlePath.GetDirectory(
                    options.OutputDirectory,
                    existingVersion);

        var candidate = new DocumentationVersion
        {
            Id = options.DocumentationId,

            ReleaseVersion = options.ReleaseVersion,

            Channel = DocumentationVersionPolicy.GetChannel(
                options.ReleaseVersion),

            GenerationId = DocumentationGenerationId.Create(),

            ReleaseCommitSha = options.ReleaseCommitSha,

            DocumentationCommitSha =
                options.DocumentationCommitSha,

            ApiReferenceCommitSha = options.BuildApiReference
                ? options.ApiReferenceCommitSha
                : existingVersion?.GetEffectiveApiReferenceCommitSha(),

            PublishedAt = DateTimeOffset.UtcNow,

            TargetFrameworks =
                existingVersion?.TargetFrameworks ?? [],

            HasApiReference = true
        };

        // Validate the proposed release before expensive generation.
        DocumentationVersionManifestUpdater.Upsert(
            manifest,
            candidate);

        await _revisionValidator.ValidateAsync(options, ct);

        using var workspace =
            new DocumentationBuildWorkspace(
                options.OutputDirectory);

        if (options.BuildGuides)
        {
            Console.WriteLine("Generating guides...");

            await _markdownBuilder.BuildAsync(
                options.SourceDirectory,
                workspace.GuidesDirectory,
                ct);
        }
        else
        {
            Console.WriteLine("Preserving existing guides...");

            workspace.PreserveGuides(
                Path.Combine(
                    existingVersionDirectory!,
                    "docs"));
        }

        if (options.BuildApiReference)
        {
            Console.WriteLine("Generating API reference...");

            var apiIndex = await BuildApiReferenceAsync(
                options,
                workspace.ApiDirectory,
                ct);

            candidate = candidate with
            {
                TargetFrameworks = apiIndex.TargetFrameworks
            };
        }
        else
        {
            Console.WriteLine("Preserving existing API reference...");

            workspace.PreserveApiReference(
                Path.Combine(
                    existingVersionDirectory!,
                    "api"));
        }

        candidate = candidate with
        {
            PublishedAt = DateTimeOffset.UtcNow
        };

        var updatedManifest =
            DocumentationVersionManifestUpdater.Upsert(
                manifest,
                candidate);

        DocumentationBundleValidator.Validate(
            workspace.RootDirectory,
            candidate);

        var publisher = new DocumentationBundlePublisher();

        await publisher.PublishAsync(
            options.OutputDirectory,
            workspace.RootDirectory,
            candidate,
            manifest,
            updatedManifest,
            ct);

        Console.WriteLine($"Documentation version '{candidate.Id}' successfully published.");
        Console.WriteLine($"Generation: {candidate.GenerationId}");
    }

    private async Task<ApiReferenceIndex> BuildApiReferenceAsync(DocsBuildOptions options, string outputDirectory, CancellationToken ct)
    {
        var catalog = await ApiPackageCatalog.LoadAsync(
            options.ApiCatalogPath,
            ct);

        var projects = await _apiDiscovery.DiscoverAsync(
            options.ApiSourceRoot,
            catalog,
            ct);

        var metadata = await _metadataExtractor.ExtractAsync(
            options.SolutionRoot,
            options.ApiSourceRoot,
            options.ApiWorkspaceDirectory,
            projects,
            ct);

        if (options.RequiresApiContractValidation)
        {
            await ValidateApiContractAsync(
                options,
                catalog,
                projects,
                metadata,
                ct);
        }

        return await _apiBuilder.BuildAsync(
            outputDirectory,
            options.DocumentationId,
            projects,
            metadata,
            ct);
    }

    private async Task ValidateApiContractAsync(
        DocsBuildOptions options,
        ApiPackageCatalog catalog,
        IReadOnlyList<ApiProject> candidateProjects,
        IReadOnlyList<ApiMetadataResult> candidateMetadata,
        CancellationToken ct)
    {
        Console.WriteLine(
            "Generating released API contract baseline...");

        var baselineProjects =
            await _apiDiscovery.DiscoverAsync(
                options.ReleaseRoot,
                catalog,
                ct);

        var baselineMetadata =
            await _metadataExtractor.ExtractAsync(
                options.SolutionRoot,
                options.ReleaseRoot,
                options.ApiWorkspaceDirectory,
                baselineProjects,
                ct);

        Console.WriteLine("Building baseline API contract snapshot...");

        var baselineItems =
            await _metadataReader.ReadAsync(
                baselineMetadata,
                ct);

        var baselineSnapshot =
            _contractSnapshotBuilder.Build(
                baselineProjects,
                baselineItems);

        Console.WriteLine("Building candidate API contract snapshot...");

        var candidateItems =
            await _metadataReader.ReadAsync(
                candidateMetadata,
                ct);

        var candidateSnapshot =
            _contractSnapshotBuilder.Build(
                candidateProjects,
                candidateItems);

        Console.WriteLine("Comparing API contracts...");

        _contractValidator.Validate(
            baselineSnapshot,
            candidateSnapshot);

        await ValidateAssemblyContractAsync(options, baselineProjects, candidateProjects, ct);
    }

    private async Task ValidateAssemblyContractAsync(DocsBuildOptions options, IReadOnlyList<ApiProject> baselineProjects, IReadOnlyList<ApiProject> candidateProjects, CancellationToken ct)
    {
        Console.WriteLine("Validating assembly-level API contract...");

        var releaseRoot = Path.TrimEndingDirectorySeparator(
            Path.GetFullPath(options.ReleaseRoot));

        var candidateRoot = Path.TrimEndingDirectorySeparator(
            Path.GetFullPath(options.ApiSourceRoot));

        var pathComparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;

        if (string.Equals(
            releaseRoot,
            candidateRoot,
            pathComparison))
        {
            throw new InvalidOperationException(
                "Independent API contract validation requires " +
                "separate release and candidate source directories.");
        }

        Console.WriteLine(
            "Building released API assemblies...");

        var baselineAssemblies =
            await _assemblyBuilder.BuildAsync(
                options.ReleaseRoot,
                baselineProjects,
                ct);

        Console.WriteLine(
            "Building candidate API assemblies...");

        var candidateAssemblies =
            await _assemblyBuilder.BuildAsync(
                options.ApiSourceRoot,
                candidateProjects,
                ct);

        await _assemblyContractValidator.ValidateAsync(
            options.SolutionRoot,
            baselineAssemblies,
            candidateAssemblies,
            ct);
    }
}
