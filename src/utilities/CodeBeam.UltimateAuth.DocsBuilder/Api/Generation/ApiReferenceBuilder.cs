using CodeBeam.UltimateAuth.Docs.Shared;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed class ApiReferenceBuilder
{
    private readonly DocFxMetadataReader _reader = new();

    private readonly ApiMetadataMerger _merger = new();

    private readonly ApiDocumentationNormalizer _normalizer = new();

    public async Task<ApiReferenceIndex> BuildAsync(
        string outputDirectory,
        string versionId,
        IReadOnlyList<ApiProject> projects,
        IReadOnlyList<ApiMetadataResult> metadata,
        CancellationToken ct = default)
    {
        var items = await _reader.ReadAsync(metadata, ct);

        var documents = _normalizer.Normalize(_merger.Merge(projects, items), versionId);

        var index = new ApiReferenceIndex
        {
            TargetFrameworks = metadata
                .Select(x => x.TargetFramework)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray(),

            Types = documents.Select(x => x.Type).ToArray()
        };

        var stagingDirectory = $"{outputDirectory}.staging-{Guid.NewGuid():N}";

        try
        {
            var typesDirectory = Path.Combine(stagingDirectory, "types");

            Directory.CreateDirectory(typesDirectory);

            foreach (var document in documents)
            {
                ct.ThrowIfCancellationRequested();

                var path = Path.Combine(typesDirectory, $"{document.Type.Id}.json");

                await WriteJsonAsync(path, document, ct);
            }

            await WriteJsonAsync(Path.Combine(stagingDirectory, "index.json"), index, ct);

            await ApiSearchData.WriteAsync(Path.Combine(stagingDirectory, ApiSearchData.FileName), documents, ct);

            ct.ThrowIfCancellationRequested();

            ReplaceDirectory(stagingDirectory, outputDirectory);
        }
        finally
        {
            if (Directory.Exists(stagingDirectory))
            {
                Directory.Delete(stagingDirectory, recursive: true);
            }
        }

        Console.WriteLine($"Generated {documents.Count} API type documents.");
        Console.WriteLine($"Generated {documents.Sum(x => x.Members.Count)} API members.");

        return index;
    }

    private static async Task WriteJsonAsync<T>(string path, T value, CancellationToken ct)
    {
        await using var stream = File.Create(path);
        await JsonSerializer.SerializeAsync(stream, value, DocumentationJson.Options, ct);
    }

    private static void ReplaceDirectory(string stagingDirectory, string outputDirectory)
    {
        var backupDirectory = $"{outputDirectory}.backup-{Guid.NewGuid():N}";

        var hasPrevious = Directory.Exists(outputDirectory);

        if (hasPrevious)
        {
            Directory.Move(outputDirectory, backupDirectory);
        }

        try
        {
            Directory.Move(stagingDirectory, outputDirectory);
        }
        catch
        {
            if (hasPrevious)
            {
                Directory.Move(backupDirectory, outputDirectory);
            }

            throw;
        }

        if (hasPrevious)
        {
            Directory.Delete(backupDirectory, recursive: true);
        }
    }
}
