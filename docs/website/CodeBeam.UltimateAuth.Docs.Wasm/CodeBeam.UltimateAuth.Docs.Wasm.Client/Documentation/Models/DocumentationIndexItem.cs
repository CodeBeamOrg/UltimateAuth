namespace CodeBeam.UltimateAuth.Docs.Wasm.Client.Documentation;

public sealed class DocumentationIndexItem
{
    public string Title { get; set; } = "";

    public string Slug { get; set; } = "";

    public int Order { get; set; } = 999;

    public string Group { get; set; } = "";

    public int GroupOrder { get; set; } = 999;
}
