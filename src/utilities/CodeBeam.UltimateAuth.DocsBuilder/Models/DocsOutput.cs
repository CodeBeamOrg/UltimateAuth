namespace CodeBeam.UltimateAuth.DocsBuilder.Models;

internal sealed record DocOutput(
    string Slug,
    string Title,
    string Html,
    List<DocsHeadingItem> Headings,
    string SourceHash,
    string BuilderVersion);
