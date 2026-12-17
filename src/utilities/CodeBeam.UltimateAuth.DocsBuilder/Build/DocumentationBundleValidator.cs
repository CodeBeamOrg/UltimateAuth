using CodeBeam.UltimateAuth.Docs.Shared;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.DocsBuilder.Build;

internal static class DocumentationBundleValidator
{
    public static void Validate(string bundleDirectory, DocumentationVersion version)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(
            bundleDirectory);

        ArgumentNullException.ThrowIfNull(version);

        DocumentationVersionManifestValidator.ValidateVersion(
            version);

        ValidateGuides(bundleDirectory);

        if (version.HasApiReference)
        {
            ValidateApiReference(
                bundleDirectory,
                version);
        }

        Console.WriteLine(
            "Documentation bundle validated.");
    }

    private static void ValidateGuides(string bundleDirectory)
    {
        var guidesDirectory = Path.Combine(
            bundleDirectory,
            "docs");

        var indexPath = Path.Combine(
            guidesDirectory,
            "docs-index.json");

        EnsureFileExists(indexPath);

        using var document = JsonDocument.Parse(
            File.ReadAllText(indexPath));

        if (document.RootElement.ValueKind !=
            JsonValueKind.Array)
        {
            throw new InvalidDataException(
                "Invalid guides index.");
        }

        if (document.RootElement.GetArrayLength() == 0)
        {
            throw new InvalidDataException(
                "The guides index is empty.");
        }

        foreach (var item in document.RootElement.EnumerateArray())
        {
            if (!item.TryGetProperty("Slug", out var slugElement) &&
                !item.TryGetProperty("slug", out slugElement))
            {
                throw new InvalidDataException(
                    "A guides index item has no slug.");
            }

            var slug = slugElement.GetString();

            if (string.IsNullOrWhiteSpace(slug))
            {
                throw new InvalidDataException(
                    "A guides index item has an empty slug.");
            }

            var segments = slug.Split('/');

            if (segments.Any(x =>
                string.IsNullOrWhiteSpace(x) ||
                x is "." or ".." ||
                x.Contains('\\') ||
                x.Contains(':')))
            {
                throw new InvalidDataException(
                    $"Invalid documentation slug: {slug}");
            }

            var pagePath = Path.Combine(
                guidesDirectory,
                $"{slug}.json");

            EnsureFileExists(pagePath);
        }
    }

    private static void ValidateApiReference(string bundleDirectory, DocumentationVersion version)
    {
        var apiDirectory = Path.Combine(
            bundleDirectory,
            "api");

        var indexPath = Path.Combine(
            apiDirectory,
            "index.json");

        EnsureFileExists(indexPath);

        var index =
            JsonSerializer.Deserialize<ApiReferenceIndex>(
                File.ReadAllText(indexPath),
                DocumentationJson.Options)
            ?? throw new InvalidDataException(
                "The API reference index is empty.");

        if (index.SchemaVersion != 1)
        {
            throw new NotSupportedException(
                $"Unsupported API schema: {index.SchemaVersion}");
        }

        if (index.Types.Count == 0)
        {
            throw new InvalidDataException(
                "The API reference contains no types.");
        }

        var frameworks = new HashSet<string>(
            version.TargetFrameworks,
            StringComparer.OrdinalIgnoreCase);

        if (!frameworks.SetEquals(index.TargetFrameworks))
        {
            throw new InvalidDataException(
                "API reference target frameworks do not " +
                "match the documentation manifest.");
        }

        var ids = new HashSet<string>(
            StringComparer.OrdinalIgnoreCase);

        foreach (var type in index.Types)
        {
            if (type.Id.Length != 64 ||
                !type.Id.All(Uri.IsHexDigit))
            {
                throw new InvalidDataException(
                    $"Invalid API type ID: {type.Id}");
            }

            if (!ids.Add(type.Id))
            {
                throw new InvalidDataException(
                    $"Duplicate API type ID: {type.Id}");
            }

            var typePath = Path.Combine(
                apiDirectory,
                "types",
                $"{type.Id}.json");

            EnsureFileExists(typePath);
        }
    }

    private static void EnsureFileExists(string path)
    {
        if (!File.Exists(path))
        {
            throw new FileNotFoundException("A required documentation file is missing.", path);
        }
    }
}
