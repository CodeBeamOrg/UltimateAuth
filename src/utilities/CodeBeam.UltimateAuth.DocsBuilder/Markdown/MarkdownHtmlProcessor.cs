using CodeBeam.UltimateAuth.DocsBuilder.Models;
using HtmlAgilityPack;
using Markdig;
using System.Text.RegularExpressions;

namespace CodeBeam.UltimateAuth.DocsBuilder.Markdown;

internal sealed class MarkdownHtmlProcessor(bool article = false)
{
    private readonly MarkdownPipeline _pipeline =
        (article
            ? new MarkdownPipelineBuilder().DisableHtml().UsePipeTables().UseFootnotes().UseDiagrams()
            : new MarkdownPipelineBuilder().UseAdvancedExtensions())
        .UseAutoIdentifiers()
        .Build();

    public (string Html, List<DocsHeadingItem> Headings)
        Process(string markdown)
    {
        var html = Markdig.Markdown.ToHtml(
            markdown,
            _pipeline);

        if (article && Regex.IsMatch(html, @"<h1(?:\s|>)", RegexOptions.NonBacktracking))
            throw new InvalidDataException("Put the article title in front matter and begin body headings at level two.");

        if (!article)
            html = RemoveFirstH1(html);

        var headings = ExtractHeadingsFromHtml(html);

        html = Regex.Replace(
            html,
            "<h2",
            "<h2 class=\"mud-scrollspy-section\"");

        html = Regex.Replace(
            html,
            "<h3",
            "<h3 class=\"mud-scrollspy-section\"");

        html = WrapTables(html, article);
        html = WrapCodeBlocks(html);

        return (html, headings);
    }

    static string RemoveFirstH1(string html)
    {
        var start = html.IndexOf("<h1");
        if (start == -1) return html;

        var end = html.IndexOf("</h1>");
        if (end == -1) return html;

        return html.Remove(start, end + 5 - start);
    }

    static List<DocsHeadingItem> ExtractHeadingsFromHtml(string html)
    {
        var result = new List<DocsHeadingItem>();

        var doc = new HtmlDocument();
        doc.LoadHtml(html);

        var nodes = doc.DocumentNode.SelectNodes("//h2 | //h3");
        if (nodes == null)
            return result;

        foreach (var node in nodes)
        {
            var id = node.GetAttributeValue("id", string.Empty);

            if (string.IsNullOrWhiteSpace(id))
                continue;

            result.Add(new DocsHeadingItem
            {
                Id = id,
                Text = HtmlEntity.DeEntitize(node.InnerText),
                Level = node.Name == "h2" ? 0 : 1
            });
        }

        return result;
    }

    static string WrapTables(string html, bool article)
    {
        var doc = new HtmlDocument();
        doc.LoadHtml(html);

        var tables = doc.DocumentNode.SelectNodes("//table");

        if (tables == null)
            return html;

        foreach (var table in tables.ToList())
        {
            var wrapper = HtmlNode.CreateNode("<div class=\"docs-table-wrapper\"></div>");
            if (article)
            {
                wrapper.SetAttributeValue("tabindex", "0");
                wrapper.SetAttributeValue("role", "region");
                wrapper.SetAttributeValue("aria-label", "Scrollable table");
            }
            table?.ParentNode?.ReplaceChild(wrapper, table);
            wrapper.AppendChild(table);
        }

        return doc.DocumentNode.InnerHtml;
    }

    static string WrapCodeBlocks(string html)
    {
        var doc = new HtmlDocument();
        doc.LoadHtml(html);

        var blocks = doc.DocumentNode.SelectNodes("//pre[code]");

        if (blocks == null)
            return html;

        foreach (var pre in blocks.ToList())
        {
            var code = pre.SelectSingleNode("./code");
            if (code == null)
                continue;

            var classes = code.GetAttributeValue("class", "");

            var language = classes.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                .FirstOrDefault(x => x.StartsWith("language-"))?
                .Replace("language-", "") ?? "text";

            var label = language.ToLowerInvariant() switch
            {
                "csharp" or "cs" => "C#",
                "javascript" or "js" => "JavaScript",
                "typescript" or "ts" => "TypeScript",
                "json" => "JSON",
                "bash" or "shell" or "sh" => "Bash",
                "razor" => "Razor",
                "html" => "HTML",
                "css" => "CSS",
                "xml" => "XML",
                "text" => "Text",
                _ => language.ToUpperInvariant()
            };

            var wrapper = HtmlNode.CreateNode("<div class=\"docs-code-wrapper\"></div>");

            var header = HtmlNode.CreateNode("<div class=\"docs-code-header\"></div>");

            var languageLabel = HtmlNode.CreateNode("<span class=\"docs-code-language\"></span>");

            languageLabel.InnerHtml = HtmlEntity.Entitize(label);

            var copyButton = HtmlNode.CreateNode("<button type=\"button\" class=\"docs-code-copy\" aria-label=\"Copy code\">Copy</button>");

            header.AppendChild(languageLabel);
            header.AppendChild(copyButton);

            pre?.ParentNode?.ReplaceChild(wrapper, pre);

            wrapper.AppendChild(header);
            wrapper.AppendChild(pre);
        }

        return doc.DocumentNode.InnerHtml;
    }
}
