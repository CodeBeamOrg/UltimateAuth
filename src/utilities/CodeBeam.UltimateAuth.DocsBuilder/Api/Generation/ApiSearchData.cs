using CodeBeam.UltimateAuth.Docs.Shared;
using HtmlAgilityPack;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal static partial class ApiSearchData
{
    public const string FileName = "search.json";

    private static readonly JsonSerializerOptions SearchOptions =
        new(DocumentationJson.Options)
        {
            WriteIndented = false
        };

    public static async Task WriteAsync(
        string outputPath,
        IEnumerable<ApiTypeDocument> documents,
        CancellationToken ct = default)
    {
        var members = documents
            .SelectMany(document => document.Members.Select(member =>
                new Member(
                    member.Name,
                    GetShortName(member.Name),
                    member.Uid,
                    member.Kind,
                    document.Type.Name,
                    document.Type.FullName,
                    document.Type.Uid,
                    document.Type.AssemblyName,
                    document.Type.Namespace,
                    document.Type.PackageId,
                    $"member-{member.Id}",
                    ToPlainText(member.Summary))))
            .OrderBy(x => x.AssemblyName, StringComparer.Ordinal)
            .ThenBy(x => x.TypeUid, StringComparer.Ordinal)
            .ThenBy(x => x.Uid, StringComparer.Ordinal)
            .ToArray();

        await using var output = File.Create(outputPath);

        await JsonSerializer.SerializeAsync(
            output,
            new
            {
                schemaVersion = 1,
                members
            },
            SearchOptions,
            ct);
    }

    private static string GetShortName(string name)
    {
        var parameterStart = name.IndexOf('(');

        return parameterStart >= 0
            ? name[..parameterStart]
            : name;
    }

    private static string ToPlainText(string? html)
    {
        if (string.IsNullOrWhiteSpace(html))
            return "";

        var document = new HtmlDocument();
        document.LoadHtml(html);

        var text = HtmlEntity.DeEntitize(
            document.DocumentNode.InnerText);

        return Whitespace().Replace(text, " ").Trim();
    }

    [GeneratedRegex(@"\s+")]
    private static partial Regex Whitespace();

    private sealed record Member(
        string Name,
        string ShortName,
        string Uid,
        string Kind,
        string TypeName,
        string TypeFullName,
        string TypeUid,
        string AssemblyName,
        string Namespace,
        string PackageId,
        string Anchor,
        string Summary);
}
