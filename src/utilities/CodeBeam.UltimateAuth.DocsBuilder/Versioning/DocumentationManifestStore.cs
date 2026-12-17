using CodeBeam.UltimateAuth.Docs.Shared;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.DocsBuilder.Versioning;

internal sealed class DocumentationManifestStore
{
    public const string FileName = "versions.json";

    private readonly string _manifestPath;

    public DocumentationManifestStore(string outputDirectory, string fileName = FileName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(outputDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);

        if (fileName != Path.GetFileName(fileName))
        {
            throw new ArgumentException(
                "Invalid manifest file name.",
                nameof(fileName));
        }

        _manifestPath = Path.Combine(
            outputDirectory,
            fileName);
    }

    public async Task<DocumentationVersionManifest> LoadAsync(
        CancellationToken ct = default)
    {
        if (!File.Exists(_manifestPath))
        {
            return new DocumentationVersionManifest();
        }

        await using var stream = new FileStream(
            _manifestPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read | FileShare.Delete);

        var manifest =
            await JsonSerializer.DeserializeAsync
                <DocumentationVersionManifest>(
                    stream,
                    DocumentationJson.Options,
                    ct);

        if (manifest is null)
        {
            throw new InvalidDataException(
                "Documentation manifest is empty.");
        }

        DocumentationVersionManifestValidator.Validate(
            manifest);

        return manifest;
    }

    public async Task SaveAsync(
        DocumentationVersionManifest manifest,
        CancellationToken ct = default)
    {
        DocumentationVersionManifestValidator.Validate(
            manifest);

        var directory =
            Path.GetDirectoryName(_manifestPath)!;

        Directory.CreateDirectory(directory);

        var temporaryPath = Path.Combine(
            directory,
            $".manifest-{Guid.NewGuid():N}.tmp");

        try
        {
            await using (var stream = new FileStream(
                temporaryPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None))
            {
                await JsonSerializer.SerializeAsync(
                    stream,
                    manifest,
                    DocumentationJson.Options,
                    ct);

                await stream.FlushAsync(ct);

                stream.Flush(flushToDisk: true);
            }

            ct.ThrowIfCancellationRequested();

            File.Move(
                temporaryPath,
                _manifestPath,
                overwrite: true);
        }
        finally
        {
            if (File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }
        }
    }
}
