using CodeBeam.UltimateAuth.Docs.Shared;

namespace CodeBeam.UltimateAuth.DocsBuilder.Versioning;

internal sealed class DocumentationManifestHistory
{
    private readonly string _historyDirectory;

    public DocumentationManifestHistory(string outputDirectory)
    {
        var outputPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(outputDirectory));

        var parent = Path.GetDirectoryName(outputPath)
            ?? throw new InvalidOperationException("Invalid documentation output directory.");

        _historyDirectory = Path.Combine(parent, $"{Path.GetFileName(outputPath)}-history");
    }

    public async Task<string> SaveAsync(DocumentationVersionManifest manifest, CancellationToken ct = default)
    {
        var snapshotId = DocumentationGenerationId.Create();

        var store = new DocumentationManifestStore(
            _historyDirectory,
            $"{snapshotId}.json");

        await store.SaveAsync(manifest, ct);

        Console.WriteLine(
            $"Manifest snapshot saved: {snapshotId}");

        return snapshotId;
    }

    public async Task<DocumentationVersionManifest> LoadAsync(
        string snapshotId,
        CancellationToken ct = default)
    {
        DocumentationGenerationId.Validate(snapshotId);

        var fileName = $"{snapshotId}.json";

        var path = Path.Combine(
            _historyDirectory,
            fileName);

        if (!File.Exists(path))
        {
            throw new FileNotFoundException(
                "Manifest snapshot was not found.",
                path);
        }

        var store = new DocumentationManifestStore(
            _historyDirectory,
            fileName);

        return await store.LoadAsync(ct);
    }

    public IReadOnlyList<string> GetSnapshotIds()
    {
        if (!Directory.Exists(_historyDirectory))
        {
            return [];
        }

        return Directory
            .EnumerateFiles(_historyDirectory, "*.json")
            .OrderByDescending(File.GetLastWriteTimeUtc)
            .Select(Path.GetFileNameWithoutExtension)
            .OfType<string>()
            .Where(DocumentationGenerationId.IsValid)
            .ToArray();
    }
}
