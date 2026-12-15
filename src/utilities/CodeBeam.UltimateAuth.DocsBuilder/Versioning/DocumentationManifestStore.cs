using CodeBeam.UltimateAuth.Docs.Shared;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.DocsBuilder.Versioning;

internal sealed class DocumentationManifestStore
{
    public const string FileName = "versions.json";

    private readonly string _manifestPath;

    public DocumentationManifestStore(string outputDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(outputDirectory);

        _manifestPath = Path.Combine(outputDirectory, FileName);
    }

    public async Task<DocumentationVersionManifest> LoadAsync(CancellationToken cancellationToken = default)
    {
        if (!File.Exists(_manifestPath))
        {
            return new DocumentationVersionManifest();
        }

        await using var stream = File.OpenRead(_manifestPath);

        var manifest =
            await JsonSerializer.DeserializeAsync<DocumentationVersionManifest>(stream, DocumentationJson.Options, cancellationToken);

        if (manifest is null)
        {
            throw new InvalidDataException("Documentation manifest is empty.");
        }

        DocumentationVersionManifestValidator.Validate(manifest);

        return manifest;
    }

    public async Task SaveAsync(DocumentationVersionManifest manifest, CancellationToken cancellationToken = default)
    {
        DocumentationVersionManifestValidator.Validate(manifest);

        var directory = Path.GetDirectoryName(_manifestPath)!;

        Directory.CreateDirectory(directory);

        var temporaryPath = Path.Combine(directory, $"{FileName}.{Guid.NewGuid():N}.tmp");

        try
        {
            await using (var stream = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                await JsonSerializer.SerializeAsync(stream, manifest, DocumentationJson.Options, cancellationToken);
                await stream.FlushAsync(cancellationToken);
            }

            cancellationToken.ThrowIfCancellationRequested();

            File.Move(temporaryPath, _manifestPath, overwrite: true);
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
