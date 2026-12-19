using System.Security.Cryptography;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.Docs.Shared;

public static class DocumentationBundleChecksums
{
    public const string FileName = "checksums.json";

    public static async Task<string> WriteAsync(string bundleDirectory, string outputPath, CancellationToken ct = default)
    {
        var checksums = await ComputeAsync(bundleDirectory, ct);

        await File.WriteAllTextAsync(outputPath, JsonSerializer.Serialize(checksums, DocumentationJson.Options), ct);

        return await ComputeFileHashAsync(outputPath, ct);
    }

    public static async Task ValidateAsync(
        string bundleDirectory,
        string checksumPath,
        string expectedChecksumHash,
        CancellationToken ct = default)
    {
        ValidateHash(expectedChecksumHash);

        var checksumHash = await ComputeFileHashAsync(checksumPath, ct);

        if (!string.Equals(checksumHash, expectedChecksumHash, StringComparison.Ordinal))
        {
            throw new InvalidDataException("Bundle checksum inventory mismatch.");
        }

        await using var stream = File.OpenRead(checksumPath);

        var expected = await JsonSerializer.DeserializeAsync<Dictionary<string, string>>(stream, DocumentationJson.Options, ct);

        if (expected is null || expected.Count == 0)
        {
            throw new InvalidDataException("Invalid bundle checksum inventory.");
        }

        var actual = await ComputeAsync(bundleDirectory, ct);

        if (actual.Count != expected.Count)
        {
            throw new InvalidDataException("Bundle file inventory mismatch.");
        }

        foreach (var item in expected)
        {
            ValidateHash(item.Value);

            if (!actual.TryGetValue(item.Key, out var actualHash))
            {
                throw new InvalidDataException($"Missing bundle file: {item.Key}");
            }

            if (!string.Equals(actualHash, item.Value, StringComparison.Ordinal))
            {
                throw new InvalidDataException($"Bundle checksum mismatch: {item.Key}");
            }
        }
    }

    public static async Task<string> ComputeFileHashAsync(string filePath, CancellationToken ct = default)
    {
        EnsureNotSymbolicLink(filePath);

        await using var stream = File.OpenRead(filePath);

        var hash = await SHA256.HashDataAsync(stream, ct);

        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static void ValidateHash(string? hash)
    {
        if (hash is not { Length: 64 } || !hash.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f'))
        {
            throw new InvalidDataException("Invalid SHA256 hash.");
        }
    }

    public static void EnsureNotSymbolicLink(string path)
    {
        var attributes = File.GetAttributes(path);

        if ((attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidDataException($"Symbolic links are not allowed: {path}");
        }
    }

    public static IEnumerable<string> EnumerateFiles(string directory)
    {
        EnsureNotSymbolicLink(directory);

        foreach (var entry in Directory.EnumerateFileSystemEntries(directory))
        {
            EnsureNotSymbolicLink(entry);

            var attributes = File.GetAttributes(entry);

            if ((attributes & FileAttributes.Directory) != 0)
            {
                foreach (var file in EnumerateFiles(entry))
                {
                    yield return file;
                }
            }
            else
            {
                yield return entry;
            }
        }
    }

    private static async Task<SortedDictionary<string, string>> ComputeAsync(string bundleDirectory, CancellationToken ct)
    {
        var checksums = new SortedDictionary<string, string>(StringComparer.Ordinal);

        foreach (var file in EnumerateFiles(bundleDirectory))
        {
            ct.ThrowIfCancellationRequested();

            var relativePath = Path.GetRelativePath(bundleDirectory, file).Replace('\\', '/');

            var hash = await ComputeFileHashAsync(file, ct);

            checksums.Add(relativePath, hash);
        }

        if (checksums.Count == 0)
        {
            throw new InvalidDataException("Documentation bundle is empty.");
        }

        return checksums;
    }
}
