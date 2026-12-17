using System.Security.Cryptography;
using System.Text.Json;
using CodeBeam.UltimateAuth.Docs.Shared;

namespace CodeBeam.UltimateAuth.DocsBuilder.Publication;

internal static class DocumentationBundleChecksumWriter
{
    public static async Task<string> WriteAsync(string bundleDirectory, string outputPath, CancellationToken ct = default)
    {
        var checksums = new SortedDictionary<string, string>(StringComparer.Ordinal);

        foreach (var file in Directory.EnumerateFiles(bundleDirectory, "*", SearchOption.AllDirectories))
        {
            ct.ThrowIfCancellationRequested();

            var relativePath = Path
                .GetRelativePath(bundleDirectory, file)
                .Replace('\\', '/');

            await using var stream = File.OpenRead(file);

            var hash = await SHA256.HashDataAsync(
                stream,
                ct);

            checksums.Add(
                relativePath,
                Convert.ToHexString(hash)
                    .ToLowerInvariant());
        }

        if (checksums.Count == 0)
        {
            throw new InvalidOperationException(
                "Documentation bundle is empty.");
        }

        await File.WriteAllTextAsync(
            outputPath,
            JsonSerializer.Serialize(
                checksums,
                DocumentationJson.Options),
            ct);

        await using var checksumStream =
            File.OpenRead(outputPath);

        var checksumHash =
            await SHA256.HashDataAsync(
                checksumStream,
                ct);

        return Convert.ToHexString(checksumHash).ToLowerInvariant();
    }
}
