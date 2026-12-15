namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed class DocFxMetadataDocument
{
    public List<DocFxMetadataItem> Items { get; set; } = [];
}

internal sealed class DocFxMetadataItem
{
    public string Uid { get; set; } = "";

    public string? Name { get; set; }

    public string? FullName { get; set; }

    public string? Type { get; set; }

    public string? Parent { get; set; }

    public string? Namespace { get; set; }

    public string? Summary { get; set; }

    public string? Remarks { get; set; }

    public List<string> Assemblies { get; set; } = [];

    public List<string> Children { get; set; } = [];

    public List<string> Inheritance { get; set; } = [];

    public List<string> Implements { get; set; } = [];

    public List<string> InheritedMembers { get; set; } = [];

    public List<string> Example { get; set; } = [];

    public DocFxSyntax? Syntax { get; set; }
}

internal sealed class DocFxSyntax
{
    public string? Content { get; set; }

    public List<DocFxParameter> Parameters { get; set; } = [];

    public List<DocFxParameter> TypeParameters { get; set; } = [];

    public DocFxReturn? Return { get; set; }
}

internal sealed class DocFxParameter
{
    public string Id { get; set; } = "";

    public string? Type { get; set; }

    public string? Description { get; set; }
}

internal sealed class DocFxReturn
{
    public string? Type { get; set; }

    public string? Description { get; set; }
}

internal sealed record FrameworkApiItem(
    string TargetFramework,
    DocFxMetadataItem Item);
