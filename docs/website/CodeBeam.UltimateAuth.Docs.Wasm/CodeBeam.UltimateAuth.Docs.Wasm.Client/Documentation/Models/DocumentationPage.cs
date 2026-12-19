using CodeBeam.UltimateAuth.Docs.Wasm.Client.Pages;

namespace CodeBeam.UltimateAuth.Docs.Wasm.Client.Documentation;

public sealed class DocumentationPage
{
    public string Slug { get; set; } = "";

    public string Title { get; set; } = "";

    public string Html { get; set; } = "";

    public List<DocsHeadingItem> Headings { get; set; } = [];
}
