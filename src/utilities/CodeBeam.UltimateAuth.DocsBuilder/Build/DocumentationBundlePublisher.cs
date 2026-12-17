using CodeBeam.UltimateAuth.Docs.Shared;
using CodeBeam.UltimateAuth.DocsBuilder.Versioning;

namespace CodeBeam.UltimateAuth.DocsBuilder.Build;

internal sealed class DocumentationBundlePublisher
{
    public async Task PublishAsync(
        string outputDirectory,
        string workspaceDirectory,
        DocumentationVersion candidate,
        DocumentationVersionManifest previousManifest,
        DocumentationVersionManifest updatedManifest,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(candidate);

        DocumentationVersionManifestValidator.Validate(previousManifest);
        DocumentationVersionManifestValidator.Validate(updatedManifest);

        DocumentationGenerationId.Validate(candidate.GenerationId
            ?? throw new InvalidOperationException("Publication requires a generation ID."));

        var publishedVersion =
            updatedManifest.Resolve(candidate.Id);

        if (publishedVersion is null ||
            publishedVersion.GenerationId != candidate.GenerationId)
        {
            throw new InvalidOperationException(
                "The updated manifest does not reference " +
                "the candidate generation.");
        }

        DocumentationBundleValidator.Validate(
            workspaceDirectory,
            candidate);

        var targetDirectory =
            DocumentationBundlePath.GetDirectory(
                outputDirectory,
                candidate);

        if (Directory.Exists(targetDirectory))
        {
            throw new InvalidOperationException(
                "The documentation generation already exists.");
        }

        var generationParent =
            Path.GetDirectoryName(targetDirectory)!;

        Directory.CreateDirectory(generationParent);

        var manifestStore =
            new DocumentationManifestStore(
                outputDirectory);

        var history =
            new DocumentationManifestHistory(
                outputDirectory);

        ct.ThrowIfCancellationRequested();

        // Move the completed bundle into immutable storage.
        Directory.Move(
            workspaceDirectory,
            targetDirectory);

        Console.WriteLine(
            $"Generation stored: {candidate.GenerationId}");

        // Validate the complete manifest before activation.
        foreach (var version in updatedManifest.Versions)
        {
            var bundleDirectory =
                DocumentationBundlePath.GetDirectory(
                    outputDirectory,
                    version);

            DocumentationBundleValidator.Validate(
                bundleDirectory,
                version);
        }

        // Preserve the previous manifest for rollback.
        await history.SaveAsync(
            previousManifest,
            ct);

        ct.ThrowIfCancellationRequested();

        // Publication commit point.
        await manifestStore.SaveAsync(
            updatedManifest,
            CancellationToken.None);

        Console.WriteLine(
            $"Published documentation bundle: {candidate.Id}");

        Console.WriteLine(
            $"Active generation: {candidate.GenerationId}");
    }
}
