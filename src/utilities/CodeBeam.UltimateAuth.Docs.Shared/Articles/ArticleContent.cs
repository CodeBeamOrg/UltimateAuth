using System.Text.RegularExpressions;

namespace CodeBeam.UltimateAuth.Docs.Shared;

public sealed record ArticleAuthor(string Name, string? Avatar = null, string? Biography = null, string[]? Links = null);

public sealed record ArticleSummary(
    string Slug, string Title, string Description, ArticleAuthor Author,
    DateOnly? PublishedAt, DateOnly? UpdatedAt, string Category, string[] Tags,
    string? CoverImage, string? CoverImageAlt, int ReadingMinutes, bool Featured, bool Draft)
{
    public string Route => $"/articles/{Slug}";
    public string CanonicalUrl => ArticleContent.SiteUrl + Route;
}

public sealed record ArticleHeading(string Id, string Text, int Level);

public sealed record ArticlePage(ArticleSummary Summary, string Html, ArticleHeading[] Headings);

public static partial class ArticleContent
{
    public const string SiteUrl = "https://ultimateauth.com";
    public const string Description = "Engineering perspectives on authentication, security, and modern application development.";
    public const string DataPath = "/article-content";
    public const string PreviewDirectory = "article-preview";
    public const string DirectoryName = "article-content";

    public static bool IsSlug(string? value) =>
        value is { Length: > 0 and <= 100 } && SlugPattern().IsMatch(value);

    [GeneratedRegex(@"\A[a-z0-9]+(?:-[a-z0-9]+)*\z")]
    private static partial Regex SlugPattern();
}
