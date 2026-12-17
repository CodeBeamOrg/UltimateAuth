using CodeBeam.UltimateAuth.Docs.Shared;
using CodeBeam.UltimateAuth.DocsBuilder.Versioning;

namespace CodeBeam.UltimateAuth.DocsBuilder.Build;

internal sealed class DocumentationBundlePublisher
{
    public async Task PublishAsync(
        string outputDirectory,
        string workspaceDirectory,
        string documentationId,
        DocumentationVersionManifest manifest,
        CancellationToken ct = default)
    {
        DocumentationVersionManifestValidator.Validate(manifest);

        Directory.CreateDirectory(outputDirectory);

        var targetDirectory = Path.Combine(
            outputDirectory,
            documentationId);

        var backupDirectory = Path.Combine(
            Path.GetDirectoryName(
                Path.TrimEndingDirectorySeparator(
                    Path.GetFullPath(outputDirectory)))!,
            $".documentation-backup-{Guid.NewGuid():N}");

        var manifestStore =
            new DocumentationManifestStore(
                outputDirectory);

        var previousVersionMoved = false;
        var newVersionMoved = false;

        ct.ThrowIfCancellationRequested();

        try
        {
            if (Directory.Exists(targetDirectory))
            {
                Directory.Move(
                    targetDirectory,
                    backupDirectory);

                previousVersionMoved = true;
            }

            Directory.Move(
                workspaceDirectory,
                targetDirectory);

            newVersionMoved = true;

            await manifestStore.SaveAsync(manifest, CancellationToken.None);
        }
        catch
        {
            if (newVersionMoved && Directory.Exists(targetDirectory))
            {
                Directory.Delete(targetDirectory, recursive: true);
            }

            if (previousVersionMoved && Directory.Exists(backupDirectory))
            {
                Directory.Move(backupDirectory, targetDirectory);
            }

            throw;
        }

        if (previousVersionMoved && Directory.Exists(backupDirectory))
        {
            try
            {
                Directory.Delete(backupDirectory, recursive: true);
            }
            catch (Exception exception)
            {
                Console.WriteLine($"WARNING: Backup cleanup failed: {exception.Message}");
            }
        }

        Console.WriteLine($"Published documentation bundle: {documentationId}");
    }
}
