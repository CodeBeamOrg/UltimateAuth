using CodeBeam.UltimateAuth.Docs.Shared;
using HtmlAgilityPack;

namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed class ApiHtmlNormalizer
{
    private static readonly HashSet<string> AllowedTags =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "p", "br", "b", "strong", "i", "em",
            "u", "s", "code", "pre", "ul", "ol", "li",
            "dl", "dt", "dd", "blockquote",
            "table", "thead", "tbody", "tr", "th", "td",
            "a", "span", "div", "hr",
            "h2", "h3", "h4", "h5", "h6"
        };

    private static readonly HashSet<string> BlockedTags =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "script", "style", "iframe", "object",
            "embed", "svg", "math", "form",
            "input", "button", "textarea",
            "template", "noscript"
        };

    private readonly ILookup<string, ApiTypeIndexItem> _types;

    private readonly string _versionId;

    public ApiHtmlNormalizer(IEnumerable<ApiTypeIndexItem> types, string versionId)
    {
        _types = types.ToLookup(x => x.Uid, StringComparer.Ordinal);
        _versionId = versionId;
    }

    public string? Normalize(string? html, string? assemblyName = null)
    {
        if (string.IsNullOrWhiteSpace(html))
            return html;

        var document = new HtmlDocument();

        document.LoadHtml(html);

        foreach (var node in document.DocumentNode
            .ChildNodes.ToArray())
        {
            NormalizeNode(node, assemblyName);
        }

        return document.DocumentNode.InnerHtml;
    }

    private void NormalizeNode(
        HtmlNode node,
        string? assemblyName)
    {
        if (node.NodeType == HtmlNodeType.Comment)
        {
            node.Remove();
            return;
        }

        if (node.NodeType != HtmlNodeType.Element)
            return;

        if (BlockedTags.Contains(node.Name))
        {
            node.Remove();
            return;
        }

        if (node.Name.Equals(
            "xref",
            StringComparison.OrdinalIgnoreCase))
        {
            ReplaceCrossReference(node, assemblyName);
            return;
        }

        foreach (var child in node.ChildNodes.ToArray())
        {
            NormalizeNode(child, assemblyName);
        }

        if (!AllowedTags.Contains(node.Name))
        {
            Unwrap(node);
            return;
        }

        var href = node.GetAttributeValue("href", "");

        node.Attributes.RemoveAll();

        if (node.Name == "a")
        {
            if (IsSafeHref(href))
            {
                node.SetAttributeValue("href", href);
            }
            else
            {
                Unwrap(node);
            }
        }
    }

    private void ReplaceCrossReference(
        HtmlNode node,
        string? assemblyName)
    {
        var uid = HtmlEntity.DeEntitize(
            node.GetAttributeValue("href", ""));

        var matches = _types[uid].ToArray();

        var sameAssembly = matches
            .Where(x => x.AssemblyName == assemblyName)
            .ToArray();

        var target = sameAssembly.Length == 1
            ? sameAssembly[0]
            : matches.Length == 1
                ? matches[0]
                : null;

        var label = HtmlEntity.DeEntitize(node.InnerText);

        if (string.IsNullOrWhiteSpace(label))
        {
            label = target?.Name ?? GetShortName(uid);
        }

        var replacement = node.OwnerDocument.CreateElement(
            target is null ? "code" : "a");

        replacement.AppendChild(
            node.OwnerDocument.CreateTextNode(
                System.Net.WebUtility.HtmlEncode(label)));

        if (target is not null)
        {
            var href =
                $"/api/{Uri.EscapeDataString(_versionId)}/" +
                $"{Uri.EscapeDataString(target.AssemblyName)}/" +
                Uri.EscapeDataString(target.Uid);

            replacement.SetAttributeValue("href", href);
        }

        node.ParentNode.ReplaceChild(replacement, node);
    }

    private static string GetShortName(string uid)
    {
        var index = uid.LastIndexOf('.');

        return index >= 0
            ? uid[(index + 1)..]
            : uid;
    }

    private static bool IsSafeHref(string href)
    {
        href = HtmlEntity.DeEntitize(href).Trim();

        if (string.IsNullOrWhiteSpace(href) ||
            href.Any(char.IsControl) ||
            href.Contains('\\'))
        {
            return false;
        }

        if (href.StartsWith('#'))
            return true;

        if (href.StartsWith('/') &&
            !href.StartsWith("//"))
        {
            return true;
        }

        return Uri.TryCreate(
                   href,
                   UriKind.Absolute,
                   out var uri) &&
               (uri.Scheme == Uri.UriSchemeHttps ||
                uri.Scheme == Uri.UriSchemeHttp);
    }

    private static void Unwrap(HtmlNode node)
    {
        var parent = node.ParentNode;

        foreach (var child in node.ChildNodes.ToArray())
        {
            child.Remove();
            parent.InsertBefore(child, node);
        }

        node.Remove();
    }
}
