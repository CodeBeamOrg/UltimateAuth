using CodeBeam.UltimateAuth.Docs.Shared;
using HtmlAgilityPack;
using System.Text.RegularExpressions;

namespace CodeBeam.UltimateAuth.DocsBuilder.Articles;

internal sealed partial class ArticleAssets(string source, string slug)
{
    private static readonly HashSet<string> ImageExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".avif", ".gif", ".jpeg", ".jpg", ".png", ".svg", ".webp"
    };

    private readonly HashSet<string> _paths = new(StringComparer.Ordinal);

    public string Add(string path, bool image)
    {
        if (!AssetPath().IsMatch(path) || path.Split('/').Any(segment => segment.EndsWith('.') || segment is "." or ".."))
        {
            throw new InvalidDataException($"Invalid article asset path '{path}'.");
        }

        var extension = Path.GetExtension(path);
        if (!ImageExtensions.Contains(extension) && (image || !extension.Equals(".pdf", StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidDataException($"Unsupported article asset '{path}'.");
        }

        var target = source;
        foreach (var segment in path.Split('/'))
        {
            target = Path.Combine(target, segment);
            if (File.Exists(target) || Directory.Exists(target))
            {
                if (File.GetAttributes(target).HasFlag(FileAttributes.ReparsePoint))
                    throw new InvalidDataException($"Symbolic links are not supported for article assets: '{path}'.");
            }
        }

        if (!File.Exists(target))
            throw new InvalidDataException($"Missing article asset '{path}'.");

        _paths.Add(path);
        return $"{ArticleContent.DataPath}/assets/{slug}/{path}";
    }

    public void RewriteLinks(HtmlDocument document)
    {
        foreach (var node in document.DocumentNode.Descendants().Where(x => x.Name is "a" or "img"))
        {
            var image = node.Name == "img";
            if (image && string.IsNullOrWhiteSpace(HtmlEntity.DeEntitize(node.GetAttributeValue("alt", ""))))
                throw new InvalidDataException("Article images require alternative text.");

            var attribute = image ? "src" : "href";
            var url = HtmlEntity.DeEntitize(node.GetAttributeValue(attribute, ""));
            if (url.Any(c => char.IsControl(c) || c == '\\') || url.StartsWith("//", StringComparison.Ordinal))
                throw new InvalidDataException($"Unsafe article URL '{url}'.");

            if (url.StartsWith('#') && !image)
            {
                node.SetAttributeValue(attribute, $"/articles/{slug}#{Uri.EscapeDataString(Uri.UnescapeDataString(url[1..]))}");
                continue;
            }

            if (url.StartsWith('/') && !image)
                continue;

            if (Uri.TryCreate(url, UriKind.Absolute, out var absolute) && !url.StartsWith('/'))
            {
                if (absolute.Scheme is not ("http" or "https") &&
                    !(absolute.Scheme == "mailto" && !image))
                    throw new InvalidDataException($"Unsafe article URL '{url}'.");

                if (!image &&
                    absolute.Scheme is "http" or "https" &&
                    !absolute.Host.Equals("ultimateauth.com", StringComparison.OrdinalIgnoreCase))
                {
                    node.SetAttributeValue("target", "_blank");
                    node.SetAttributeValue("rel", "noopener noreferrer");
                }

                continue;
            }

            node.SetAttributeValue(attribute, Add(url, image));
        }
    }

    public void CopyTo(string output)
    {
        foreach (var path in _paths.Order(StringComparer.Ordinal))
        {
            var target = Path.Combine(output, "assets", slug, path);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(Path.Combine(source, path), target);
        }
    }

    [GeneratedRegex(@"\A[A-Za-z0-9_-][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*\z")]
    private static partial Regex AssetPath();
}
