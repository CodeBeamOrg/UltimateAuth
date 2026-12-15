namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed record ApiProject
{
    public required string Name { get; init; }

    public required string ProjectPath { get; init; }

    public required string PackageId { get; init; }

    public required string AssemblyName { get; init; }

    public required string GroupId { get; init; }

    public required string GroupTitle { get; init; }

    public required int GroupOrder { get; init; }

    public required IReadOnlyList<string> TargetFrameworks
    {
        get;
        init;
    }
}
