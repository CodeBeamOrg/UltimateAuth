using CodeBeam.UltimateAuth.Docs.Shared;
using CodeBeam.UltimateAuth.DocsBuilder.Build;
using CodeBeam.UltimateAuth.DocsBuilder.Versioning;
using System.Security.Cryptography;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.DocsBuilder.Publication;

internal sealed class DocumentationPublicationExporter
{
    public async Task ExportAsync(
        string storageDirectory,
        string publicationDirectory,
        string documentationId,
        string? baselineManifestPath,
        CancellationToken ct = default)
    {
        var manifestStore = new DocumentationManifestStore(storageDirectory);
        var manifest = await manifestStore.LoadAsync(ct);

        var version = manifest.Resolve(documentationId)
            ?? throw new InvalidOperationException($"Documentation version '{documentationId}' was not found.");

        var generationId = version.GenerationId
            ?? throw new InvalidOperationException("Publication requires an immutable generation.");

        DocumentationGenerationId.Validate(generationId);

        if (!version.HasApiReference)
        {
            throw new InvalidOperationException("Production publication requires an API reference.");
        }

        var bundleDirectory =
            DocumentationBundlePath.GetDirectory(
                storageDirectory,
                version);

        DocumentationBundleValidator.Validate(
            bundleDirectory,
            version);

        var outputPath =
            Path.GetFullPath(publicationDirectory);

        var storagePath =
            Path.GetFullPath(storageDirectory);

        var relativePath =
            Path.GetRelativePath(storagePath, outputPath);

        if (relativePath == "." ||
            (!Path.IsPathRooted(relativePath) &&
             relativePath != ".." &&
             !relativePath.StartsWith(
                 $"..{Path.DirectorySeparatorChar}",
                 StringComparison.Ordinal)))
        {
            throw new InvalidOperationException("Publication output must be outside documentation storage.");
        }

        if (Directory.Exists(outputPath) || File.Exists(outputPath))
        {
            throw new InvalidOperationException("Publication output already exists.");
        }

        var publicationId =
            DocumentationGenerationId.Create();

        var stagingPath =
            $"{outputPath}.staging-{publicationId}";

        Directory.CreateDirectory(stagingPath);

        try
        {
            var exportedBundle = Path.Combine(
                stagingPath,
                "bundle");

            CopyDirectory(
                bundleDirectory,
                exportedBundle,
                ct);

            DocumentationBundleValidator.Validate(
                exportedBundle,
                version);

            var manifestPath = Path.Combine(
                stagingPath,
                DocumentationManifestStore.FileName);

            await File.WriteAllTextAsync(
                manifestPath,
                JsonSerializer.Serialize(
                    manifest,
                    DocumentationJson.Options),
                ct);

            var checksumPath = Path.Combine(stagingPath, "checksums.json");

            var bundleChecksumsSha256 =
                await DocumentationBundleChecksumWriter.WriteAsync(
                    exportedBundle,
                    checksumPath,
                    ct);

            var descriptor =
                new DocumentationPublicationDescriptor
                {
                    PublicationId = publicationId,
                    DocumentationId = version.Id,
                    GenerationId = generationId,
                    ExpectedManifestSha256 =
                        baselineManifestPath is null
                            ? null
                            : await ComputeHashAsync(baselineManifestPath, ct),
                    ManifestSha256 = await ComputeHashAsync(
                            manifestPath,
                            ct),
                    BundleChecksumsSha256 = bundleChecksumsSha256,
                };

            var descriptorPath = Path.Combine(stagingPath, "publication.json");

            await File.WriteAllTextAsync(
                descriptorPath,
                JsonSerializer.Serialize(
                    descriptor,
                    DocumentationJson.Options),
                ct);

            ct.ThrowIfCancellationRequested();

            Directory.Move(stagingPath, outputPath);

            Console.WriteLine($"Publication package exported: {outputPath}");
            Console.WriteLine($"Publication ID: {publicationId}");
        }
        finally
        {
            if (Directory.Exists(stagingPath))
            {
                Directory.Delete(stagingPath, recursive: true);
            }
        }
    }

    private static async Task<string> ComputeHashAsync(string path, CancellationToken ct)
    {
        await using var stream = File.OpenRead(path);

        var hash = await SHA256.HashDataAsync(stream, ct);

        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static void CopyDirectory(string source, string destination, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        Directory.CreateDirectory(destination);

        foreach (var file in Directory.EnumerateFiles(source))
        {
            ct.ThrowIfCancellationRequested();

            File.Copy(
                file,
                Path.Combine(
                    destination,
                    Path.GetFileName(file)),
                overwrite: false);
        }

        foreach (var directory in Directory.EnumerateDirectories(source))
        {
            CopyDirectory(directory, Path.Combine(destination, Path.GetFileName(directory)), ct);
        }
    }
}
