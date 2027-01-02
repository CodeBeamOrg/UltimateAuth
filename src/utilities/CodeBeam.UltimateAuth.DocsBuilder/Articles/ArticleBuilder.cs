using CodeBeam.UltimateAuth.Docs.Shared;
using CodeBeam.UltimateAuth.DocsBuilder.Markdown;
using CodeBeam.UltimateAuth.DocsBuilder.Models;
using HtmlAgilityPack;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace CodeBeam.UltimateAuth.DocsBuilder.Articles;

internal static partial class ArticleBuilder
{
    private static readonly IDeserializer Yaml = new DeserializerBuilder()
        .WithNamingConvention(CamelCaseNamingConvention.Instance)
        .WithDuplicateKeyChecking()
        .Build();

    public static void Build(string source, string output, bool preview)
    {
        var authors = ReadAuthors(Path.Combine(source, "authors.json"));
        var slugs = new HashSet<string>(StringComparer.Ordinal);
        var articles = new List<(ArticlePage Page, ArticleAssets Assets)>();
        var processor = new MarkdownHtmlProcessor(article: true);

        foreach (var directory in Directory.GetDirectories(source).Order(StringComparer.Ordinal))
        {
            var file = Path.Combine(directory, "index.md");
            try
            {
                if (File.GetAttributes(directory).HasFlag(FileAttributes.ReparsePoint) ||
                    File.GetAttributes(file).HasFlag(FileAttributes.ReparsePoint))
                    throw new InvalidDataException("Article sources must be regular files and directories.");

                var (metadata, markdown) = Parse(File.ReadAllText(file));
                if (!ArticleContent.IsSlug(metadata.Slug) || !slugs.Add(metadata.Slug!))
                    throw new InvalidDataException($"Invalid or duplicate slug '{metadata.Slug}'.");

                if (metadata.Slug != Path.GetFileName(directory))
                    throw new InvalidDataException("The slug must match the article directory.");

                if (!authors.TryGetValue(Required(metadata.Author, "author"), out var author))
                    throw new InvalidDataException($"Unknown author '{metadata.Author}'.");

                var draft = metadata.Draft ?? throw new InvalidDataException("Expected an explicit draft flag.");
                var published = ParseDate(metadata.PublishedAt, "publishedAt");
                var updated = ParseDate(metadata.UpdatedAt, "updatedAt");
                if (!draft && published is null || updated is not null && (published is null || updated < published))
                    throw new InvalidDataException("A published article requires a publication date. An update date cannot precede it.");

                var assets = new ArticleAssets(directory, metadata.Slug!);
                var cover = metadata.CoverImage is null ? null : assets.Add(metadata.CoverImage, image: true);
                if (cover is not null)
                    Required(metadata.CoverImageAlt, "coverImageAlt");
                if (cover is null && metadata.CoverImageAlt is not null)
                    throw new InvalidDataException("coverImageAlt requires a cover image.");

                var (html, headings) = processor.Process(markdown);
                var document = new HtmlDocument();
                document.LoadHtml(html);

                LinkNumberedReferences(document);
                AddReferenceAnchors(document);
                assets.RewriteLinks(document);

                var words = Words().Count(HtmlEntity.DeEntitize(document.DocumentNode.InnerText));
                var tags = metadata.Tags ?? [];
                if (tags.Any(string.IsNullOrWhiteSpace) || tags.Distinct(StringComparer.OrdinalIgnoreCase).Count() != tags.Length)
                    throw new InvalidDataException("Tags must be non-empty and unique.");
                var summary = new ArticleSummary(metadata.Slug!, Required(metadata.Title, "title"),
                    Required(metadata.Description, "description"), author, published, updated,
                    Required(metadata.Category, "category"), tags, cover, metadata.CoverImageAlt,
                    Math.Max(1, (int)Math.Ceiling(words / 220d)), metadata.Featured, draft);
                articles.Add((new ArticlePage(summary, document.DocumentNode.InnerHtml,
                    headings.Select(x => new ArticleHeading(x.Id, x.Text, x.Level)).ToArray()), assets));
            }
            catch (Exception error) when (error is InvalidDataException or FormatException or IOException or YamlDotNet.Core.YamlException)
            {
                throw new InvalidDataException($"Article '{file}': {error.Message}", error);
            }
        }

        var ordered = articles.OrderByDescending(x => x.Page.Summary.Featured)
            .ThenByDescending(x => x.Page.Summary.PublishedAt)
            .ThenBy(x => x.Page.Summary.Slug, StringComparer.Ordinal).ToArray();
        Write(Path.Combine(output, ArticleContent.DirectoryName), ordered.Where(x => !x.Page.Summary.Draft));
        var previewPath = Path.Combine(output, ArticleContent.PreviewDirectory);
        if (preview)
            Write(previewPath, ordered);
        else
            Clear(previewPath);
    }

    private static Dictionary<string, ArticleAuthor> ReadAuthors(string path)
    {
        using var json = JsonDocument.Parse(File.ReadAllText(path));
        var authors = new Dictionary<string, ArticleAuthor>(StringComparer.Ordinal);
        foreach (var property in json.RootElement.EnumerateObject())
        {
            var author = property.Value.Deserialize<ArticleAuthor>(DocumentationJson.Options);
            if (!ArticleContent.IsSlug(property.Name) || author is null || string.IsNullOrWhiteSpace(author.Name) ||
                author.Avatar is not null && !IsHttps(author.Avatar) ||
                author.Links?.Any(link => !IsHttps(link)) == true || !authors.TryAdd(property.Name, author))
                throw new InvalidDataException($"Invalid or duplicate author '{property.Name}' in '{path}'.");
        }

        return authors;
    }

    private static bool IsHttps(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps &&
        !string.IsNullOrEmpty(uri.Host) && string.IsNullOrEmpty(uri.UserInfo);

    private static (Metadata, string) Parse(string text)
    {
        using var reader = new StringReader(text);
        if (reader.ReadLine() != "---")
            throw new InvalidDataException("Expected YAML front matter delimited by '---'.");

        var yaml = new List<string>();
        while (reader.ReadLine() is { } line)
        {
            if (line == "---")
            {
                var metadata = Yaml.Deserialize<Metadata>(string.Join('\n', yaml));
                var body = reader.ReadToEnd();
                if (metadata is not null && !string.IsNullOrWhiteSpace(body))
                    return (metadata, body);

                break;
            }

            yaml.Add(line);
        }

        throw new InvalidDataException("An article requires YAML metadata and a Markdown body.");
    }

    private static string Required(string? value, string field) =>
        string.IsNullOrWhiteSpace(value) ? throw new InvalidDataException($"Missing '{field}'.") : value.Trim();

    private static DateOnly? ParseDate(string? value, string field) =>
        value is null ? null : DateOnly.TryParseExact(value, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date)
            ? date : throw new InvalidDataException($"'{field}' must use YYYY-MM-DD.");

    private static void AddReferenceAnchors(HtmlDocument document)
    {
        var ids = document.DocumentNode.Descendants().Where(x => x.Attributes["id"] is not null)
            .Select(x => x.Id).ToHashSet(StringComparer.Ordinal);
        var links = document.DocumentNode.Descendants("a")
            .Select(x => x.GetAttributeValue("href", ""))
            .Where(x => ReferenceLink().IsMatch(x))
            .ToHashSet(StringComparer.Ordinal);

        foreach (var paragraph in document.DocumentNode.Descendants("p"))
        {
            var reference = ReferenceNumber().Match(paragraph.InnerText);
            if (!reference.Success)
                continue;

            var id = "reference-" + reference.Groups[1].Value;
            if (links.Remove("#" + id))
            {
                if (!ids.Add(id))
                    throw new InvalidDataException($"Duplicate reference anchor '{id}'.");
                paragraph.Id = id;
            }
        }

        if (links.Count > 0)
            throw new InvalidDataException($"Missing numbered references: {string.Join(", ", links.Order(StringComparer.Ordinal))}.");
    }

    private static void Write(string directory, IEnumerable<(ArticlePage Page, ArticleAssets Assets)> articles)
    {
        Clear(directory);
        Directory.CreateDirectory(Path.Combine(directory, "pages"));
        var index = new List<ArticleSummary>();
        var search = new List<GuideSearchData.Section>();
        foreach (var (page, assets) in articles)
        {
            var summary = page.Summary;
            index.Add(summary);
            assets.CopyTo(directory);
            WriteJson(Path.Combine(directory, "pages", summary.Slug + ".json"), page);

            var start = search.Count;
            GuideSearchData.AddSections(search, new DocOutput(summary.Slug, summary.Title, page.Html, [], "", ""),
                summary.Category, summary.Description, [.. summary.Tags, summary.Author.Name]);

            for (var i = start; i < search.Count; i++)
                search[i] = search[i] with { Breadcrumbs = ["Articles", summary.Category, summary.Author.Name, .. search[i].Breadcrumbs.Skip(1)] };
        }

        WriteJson(Path.Combine(directory, "index.json"), index);
        WriteJson(Path.Combine(directory, "search.json"), new { schemaVersion = 1, sections = search });
        BuildFeed(index.Where(x => !x.Draft)).Save(Path.Combine(directory, "feed.xml"));
    }

    private static XDocument BuildFeed(IEnumerable<ArticleSummary> articles)
    {
        XNamespace atom = "http://www.w3.org/2005/Atom";
        XNamespace dc = "http://purl.org/dc/elements/1.1/";
        var url = ArticleContent.SiteUrl + "/articles";
        return new XDocument(new XElement("rss", new XAttribute("version", "2.0"),
            new XAttribute(XNamespace.Xmlns + "atom", atom), new XAttribute(XNamespace.Xmlns + "dc", dc),
            new XElement("channel", new XElement("title", "UltimateAuth Articles"),
                new XElement("link", url), new XElement("description", ArticleContent.Description),
                new XElement(atom + "link", new XAttribute("href", url + "/feed.xml"),
                    new XAttribute("rel", "self"), new XAttribute("type", "application/rss+xml")),
                articles.OrderByDescending(x => x.PublishedAt).ThenBy(x => x.Slug, StringComparer.Ordinal)
                    .Select(x => new XElement("item",
                        new XElement("title", x.Title), new XElement("link", x.CanonicalUrl),
                        new XElement("guid", x.CanonicalUrl), new XElement("description", x.Description),
                        new XElement(dc + "creator", x.Author.Name),
                        new XElement("category", x.Category),
                        new XElement("pubDate", x.PublishedAt!.Value.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc)
                            .ToString("R", CultureInfo.InvariantCulture)))))));
    }

    private static void Clear(string directory)
    {
        if (Directory.Exists(directory))
            Directory.Delete(directory, recursive: true);
    }

    private static void WriteJson<T>(string file, T value) =>
        File.WriteAllText(file, JsonSerializer.Serialize(value, DocumentationJson.Options));

    private static void LinkNumberedReferences(HtmlDocument document)
    {
        var referencesHeading = document.DocumentNode
            .Descendants("h2")
            .FirstOrDefault(x => string.Equals(
                HtmlEntity.DeEntitize(x.InnerText).Trim(),
                "References",
                StringComparison.OrdinalIgnoreCase));

        if (referencesHeading is null)
            return;

        var textNodes = document.DocumentNode
            .Descendants()
            .TakeWhile(x => x != referencesHeading)
            .OfType<HtmlTextNode>()
            .Where(x => !x.Ancestors().Any(a =>
                a.Name is "pre" or "code" or "a"
                    or "script" or "style" or "svg"
                    or "math"))
            .ToArray();

        foreach (var node in textNodes)
        {
            var text = node.Text;
            var matches = Regex.Matches(text, @"\[(\d+)\]", RegexOptions.NonBacktracking);

            if (matches.Count == 0)
                continue;

            var parent = node.ParentNode;
            var position = 0;

            foreach (Match match in matches)
            {
                if (match.Index > position)
                {
                    parent?.InsertBefore(
                        document.CreateTextNode(
                            text[position..match.Index]),
                        node);
                }

                var link = document.CreateElement("a");

                link.SetAttributeValue(
                    "href",
                    $"#reference-{match.Groups[1].Value}");

                link.AppendChild(
                    document.CreateTextNode(match.Value));

                parent?.InsertBefore(link, node);

                position = match.Index + match.Length;
            }

            if (position < text.Length)
            {
                parent?.InsertBefore(
                    document.CreateTextNode(text[position..]),
                    node);
            }

            parent?.RemoveChild(node);
        }
    }

    [GeneratedRegex(@"\p{L}[\p{L}\p{M}\p{N}'’-]*")]
    private static partial Regex Words();

    [GeneratedRegex(@"\A\[(\d+)\]\s")]
    private static partial Regex ReferenceNumber();

    [GeneratedRegex(@"\A#reference-\d+\z")]
    private static partial Regex ReferenceLink();

    private sealed class Metadata
    {
        public string? Title { get; set; }
        public string? Slug { get; set; }
        public string? Description { get; set; }
        public string? Author { get; set; }
        public string? PublishedAt { get; set; }
        public string? UpdatedAt { get; set; }
        public string? Category { get; set; }
        public string[]? Tags { get; set; }
        public string? CoverImage { get; set; }
        public string? CoverImageAlt { get; set; }
        public bool Featured { get; set; }
        public bool? Draft { get; set; }
}
}
