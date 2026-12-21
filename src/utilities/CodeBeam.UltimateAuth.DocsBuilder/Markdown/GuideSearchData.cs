using CodeBeam.UltimateAuth.Docs.Shared;
using CodeBeam.UltimateAuth.DocsBuilder.Models;
using HtmlAgilityPack;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace CodeBeam.UltimateAuth.DocsBuilder.Markdown;

internal static partial class GuideSearchData
{
    public const string FileName = "search.json";

    private static readonly JsonSerializerOptions CatalogOptions = new(DocumentationJson.Options)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    private static readonly JsonSerializerOptions SearchOptions = new(DocumentationJson.Options)
    {
        WriteIndented = false
    };

    public static void AddSections(List<Section> sections, DocOutput page, string group, string description, string[] keywords)
    {
        var html = new HtmlDocument();
        html.LoadHtml(page.Html);
        var headings = new List<(int Level, string Title)>();
        var anchor = (string?)null;
        var heading = "";
        var text = new List<string>();
        var breadcrumbs = new[] { group, page.Title };
        var anchors = new HashSet<string>(StringComparer.Ordinal);

        void AddSection()
        {
            sections.Add(new Section(page.Slug, anchor, page.Title, heading, breadcrumbs,
                description, keywords, Whitespace().Replace(string.Join(" ", text), " ").Trim()));
            text.Clear();
        }

        void Visit(HtmlNode node)
        {
            if (node.Name is "script" or "style" or "template" or "button" ||
                node.Attributes["hidden"] is not null ||
                node.GetAttributeValue("aria-hidden", "") == "true" ||
                node.GetClasses().Any(x => x is "mermaid" or "docs-code-header"))
                return;

            if (node.Name.Length == 2 && node.Name[0] == 'h' && node.Name[1] is >= '1' and <= '6')
            {
                var id = node.Id;
                if (!string.IsNullOrWhiteSpace(id))
                {
                    if (!anchors.Add(id))
                        throw new InvalidDataException($"Duplicate heading anchor '{page.Slug}#{id}'.");

                    AddSection();
                    var level = node.Name[1] - '0';
                    headings.RemoveAll(x => x.Level >= level);
                    breadcrumbs = [group, page.Title, .. headings.Select(x => x.Title)];
                    anchor = id;
                    heading = HtmlEntity.DeEntitize(node.InnerText).Trim();
                    headings.Add((level, heading));
                    return;
                }
            }

            if (node.NodeType == HtmlNodeType.Text)
            {
                text.Add(HtmlEntity.DeEntitize(node.InnerText));
                return;
            }

            foreach (var child in node.ChildNodes)
                Visit(child);
        }

        Visit(html.DocumentNode);
        AddSection();
    }

    public static async Task WriteAsync(string sourceDirectory, string outputPath, List<Section> sections, CancellationToken ct)
    {
        var catalogPath = Path.Combine(sourceDirectory, "_search-vocabulary.json");
        Concept[] concepts = [];

        // A release can select a guides revision from before the catalog was introduced.
        if (File.Exists(catalogPath))
        {
            try
            {
                await using var source = File.OpenRead(catalogPath);
                var catalog = await JsonSerializer.DeserializeAsync<Catalog>(source, CatalogOptions, ct);
                if (catalog?.SchemaVersion != 1 || catalog.Concepts is null)
                    throw new InvalidDataException("Expected vocabulary schema version 1 and a concepts array.");

                concepts = catalog.Concepts;
                ValidateConcepts(concepts, sections);
            }
            catch (Exception error) when (error is JsonException or InvalidDataException)
            {
                throw new InvalidDataException($"Invalid search vocabulary in '{catalogPath}': {error.Message}", error);
            }
        }

        await using var output = File.Create(outputPath);
        await JsonSerializer.SerializeAsync(output, new { schemaVersion = 1, sections, concepts }, SearchOptions, ct);
    }

    private static void ValidateConcepts(Concept[] concepts, List<Section> sections)
    {
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var destinations = sections.Select(x => new Reference(x.Slug, x.Anchor)).ToHashSet();

        foreach (var concept in concepts)
        {
            if (concept is null || concept.Id is null || !ConceptId().IsMatch(concept.Id) || !ids.Add(concept.Id))
                throw new InvalidDataException("Concept IDs must be unique lowercase kebab-case identifiers.");

            if (concept.Aliases is null || concept.Related is null || concept.References is not { Length: > 0 })
                throw new InvalidDataException($"Concept '{concept.Id}' requires aliases, references and related arrays, and at least one reference.");

            foreach (var name in concept.Aliases.Prepend(concept.Term))
            {
                if (string.IsNullOrWhiteSpace(name) || name != name.Trim() || !names.Add(name))
                    throw new InvalidDataException($"Concept '{concept.Id}' has an empty, untrimmed or duplicate term or alias.");
            }

            if (concept.References.Distinct().Count() != concept.References.Length ||
                concept.References.Any(x => x is null || !destinations.Contains(x)))
                throw new InvalidDataException($"Concept '{concept.Id}' has a duplicate or unresolved guide reference.");
        }

        foreach (var concept in concepts)
        {
            if (concept.Related.Distinct().Count() != concept.Related.Length ||
                concept.Related.Any(x => x == concept.Id || !ids.Contains(x)))
                throw new InvalidDataException($"Concept '{concept.Id}' has a duplicate, self-referential or unknown related concept.");
        }
    }

    [GeneratedRegex(@"\s+")]
    private static partial Regex Whitespace();

    [GeneratedRegex(@"\A[a-z0-9]+(-[a-z0-9]+)*\z")]
    private static partial Regex ConceptId();

    internal sealed record Section(string Slug, string? Anchor, string Title, string Heading, string[] Breadcrumbs,
        string Description, string[] Keywords, string Text);

    private sealed record Catalog(int SchemaVersion, Concept[] Concepts);

    private sealed record Concept(string Id, string Term, string[] Aliases, Reference[] References, string[] Related);

    private sealed record Reference(string Slug, string? Anchor);
}
