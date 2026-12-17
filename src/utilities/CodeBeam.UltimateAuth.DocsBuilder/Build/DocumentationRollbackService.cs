using CodeBeam.UltimateAuth.Docs.Shared;
using CodeBeam.UltimateAuth.DocsBuilder.Infrastructure;
using CodeBeam.UltimateAuth.DocsBuilder.Versioning;

namespace CodeBeam.UltimateAuth.DocsBuilder.Build;

internal sealed class DocumentationRollbackService
{
    public async Task RollbackAsync(string outputDirectory, string snapshotId, CancellationToken ct = default)
    {
        await using var publicationLock = await DocumentationPublicationLock.AcquireAsync(outputDirectory, ct);

        var manifestStore =
            new DocumentationManifestStore(
                outputDirectory);

        var history =
            new DocumentationManifestHistory(
                outputDirectory);

        var currentManifest =
            await manifestStore.LoadAsync(ct);

        var rollbackManifest =
            await history.LoadAsync(
                snapshotId,
                ct);

        if (rollbackManifest.Versions.Count == 0)
        {
            throw new InvalidOperationException(
                "Cannot roll back to an empty documentation manifest.");
        }

        foreach (var version in rollbackManifest.Versions)
        {
            var bundleDirectory =
                DocumentationBundlePath.GetDirectory(
                    outputDirectory,
                    version);

            DocumentationBundleValidator.Validate(
                bundleDirectory,
                version);
        }

        var recoverySnapshotId =
            await history.SaveAsync(
                currentManifest,
                ct);

        ct.ThrowIfCancellationRequested();

        await manifestStore.SaveAsync(
            rollbackManifest,
            CancellationToken.None);

        Console.WriteLine($"Documentation rolled back to snapshot: {snapshotId}");
        Console.WriteLine($"Recovery snapshot: {recoverySnapshotId}");
    }
}
