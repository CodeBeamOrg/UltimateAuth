using CodeBeam.UltimateAuth.DocsBuilder.Models;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.DocsBuilder.Markdown;

internal sealed class MarkdownDocumentationBuilder
{
    private const string BuilderVersion = "2";

    private const string IndexFileName = "docs-index.json";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    private readonly MarkdownHtmlProcessor _htmlProcessor = new();

    public async Task BuildAsync(string sourceDirectory, string outputDirectory, CancellationToken cancellationToken = default)
    {
        if (!Directory.Exists(sourceDirectory))
        {
            throw new DirectoryNotFoundException($"Documentation source not found: {sourceDirectory}");
        }

        Directory.CreateDirectory(outputDirectory);

        var groupOrders = await LoadGroupOrdersAsync(sourceDirectory, cancellationToken);

        var markdownFiles = Directory
            .GetFiles(sourceDirectory, "*.md", new EnumerationOptions
            {
                RecurseSubdirectories = true,
                AttributesToSkip = FileAttributes.ReparsePoint
            })
            .OrderBy(x => x, StringComparer.Ordinal)
            .ToArray();

        if (markdownFiles.Length == 0)
        {
            throw new InvalidOperationException("No Markdown documentation files were found.");
        }

        var allDocs = new List<DocIndexItem>();
        var searchSections = new List<GuideSearchData.Section>();

        var expectedOutputs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var slugs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var file in markdownFiles)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var relativePath = Path.GetRelativePath(sourceDirectory, file);
            var slug = MarkdownFrontmatterParser.NormalizeSlug(relativePath);

            if (!slugs.Add(slug))
            {
                throw new InvalidOperationException($"Duplicate documentation slug: '{slug}'.");
            }

            var outputRelativePath = Path.ChangeExtension(relativePath, ".json");

            if (string.Equals(outputRelativePath, IndexFileName, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(outputRelativePath, GuideSearchData.FileName, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"Reserved documentation output: '{outputRelativePath}'.");
            }

            var outputPath = Path.GetFullPath(Path.Combine(outputDirectory, outputRelativePath));
            expectedOutputs.Add(outputPath);

            var markdown = await File.ReadAllTextAsync(file, cancellationToken);

            var (metadata, content) = MarkdownFrontmatterParser.Parse(markdown);

            var title = ResolveTitle(metadata, content, file);

            var order = ResolveOrder(metadata, file);

            var group = metadata.GetValueOrDefault("group", "");

            var groupOrder = groupOrders.GetValueOrDefault(group, 999);

            allDocs.Add(new DocIndexItem
            {
                Title = title,
                Slug = slug,
                Order = order,
                Group = group,
                GroupOrder = groupOrder
            });

            var sourceHash = ComputeSourceHash(markdown);

            var document = await ReadReusableOutputAsync(outputPath, sourceHash, slug, title, cancellationToken);
            if (document is null)
            {
                Console.WriteLine($"Processing: {relativePath}");

                var (html, headings) = _htmlProcessor.Process(content);
                document = new DocOutput(slug, title, html, headings, sourceHash, BuilderVersion);

                Directory.CreateDirectory(Path.GetDirectoryName(outputPath)!);
                await WriteJsonAsync(outputPath, document, cancellationToken);
            }

            var description = metadata.GetValueOrDefault("description", "");
            var keywords = metadata.TryGetValue("keywords", out var keywordList)
                ? keywordList.Split(',', StringSplitOptions.TrimEntries)
                : [];

            if ((metadata.ContainsKey("description") && string.IsNullOrWhiteSpace(description)) ||
                keywords.Any(string.IsNullOrWhiteSpace) ||
                keywords.Distinct(StringComparer.OrdinalIgnoreCase).Count() != keywords.Length)
            {
                throw new InvalidDataException($"Invalid search description or keywords in '{file}'.");
            }

            GuideSearchData.AddSections(searchSections, document, group, description, keywords);
        }

        var searchPath = Path.Combine(outputDirectory, GuideSearchData.FileName);
        await GuideSearchData.WriteAsync(sourceDirectory, searchPath, searchSections, cancellationToken);
        expectedOutputs.Add(Path.GetFullPath(searchPath));

        RemoveStaleOutputs(outputDirectory, expectedOutputs);

        var ordered = allDocs
            .OrderBy(x => x.GroupOrder)
            .ThenBy(x => x.Group, StringComparer.Ordinal)
            .ThenBy(x => x.Order)
            .ThenBy(x => x.Slug, StringComparer.Ordinal)
            .ToArray();

        await WriteJsonAsync(Path.Combine(outputDirectory, IndexFileName), ordered, cancellationToken);

        Console.WriteLine($"Generated {ordered.Length} documentation entries.");
    }

    private static string ResolveTitle(Dictionary<string, string> metadata, string content, string file)
    {
        if (metadata.TryGetValue("title", out var title) && !string.IsNullOrWhiteSpace(title))
        {
            return title;
        }

        return MarkdownFrontmatterParser.ExtractTitle(content) ?? Path.GetFileNameWithoutExtension(file);
    }

    private static int ResolveOrder(Dictionary<string, string> metadata, string file)
    {
        if (!metadata.TryGetValue("order", out var value))
            return 999;

        if (!int.TryParse(value, out var order))
        {
            throw new InvalidDataException($"Invalid documentation order in '{file}'.");
        }

        return order;
    }

    private static string ComputeSourceHash(string markdown)
    {
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(markdown)));
    }

    private static async Task<Dictionary<string, int>>
        LoadGroupOrdersAsync(string sourceDirectory, CancellationToken cancellationToken)
    {
        var path = Path.Combine(sourceDirectory, "_groups.json");

        if (!File.Exists(path))
        {
            return new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        }

        var json = await File.ReadAllTextAsync(path, cancellationToken);

        var result = JsonSerializer.Deserialize<Dictionary<string, int>>(json);

        return new Dictionary<string, int>(
            result ?? new Dictionary<string, int>(),
            StringComparer.OrdinalIgnoreCase);
    }

    private static async Task<DocOutput?> ReadReusableOutputAsync(string outputPath, string sourceHash, string slug, string title, CancellationToken cancellationToken)
    {
        if (!File.Exists(outputPath))
            return null;

        try
        {
            var json = await File.ReadAllTextAsync(outputPath, cancellationToken);

            var existing = JsonSerializer.Deserialize<DocOutput>(json);

            return existing is not null &&
                existing.SourceHash == sourceHash &&
                existing.BuilderVersion == BuilderVersion &&
                existing.Slug == slug &&
                existing.Title == title ? existing : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static void RemoveStaleOutputs(string outputDirectory, HashSet<string> expectedOutputs)
    {
        foreach (var file in Directory.EnumerateFiles(outputDirectory, "*.json", SearchOption.AllDirectories))
        {
            if (string.Equals(Path.GetRelativePath(outputDirectory, file), IndexFileName, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!expectedOutputs.Contains(Path.GetFullPath(file)))
            {
                File.Delete(file);

                Console.WriteLine($"Removed: {Path.GetRelativePath(outputDirectory, file)}");
            }
        }
    }

    private static async Task WriteJsonAsync<T>(string path, T value, CancellationToken cancellationToken)
    {
        var json = JsonSerializer.Serialize(value, JsonOptions);

        await File.WriteAllTextAsync(path, json, cancellationToken);
    }
}
