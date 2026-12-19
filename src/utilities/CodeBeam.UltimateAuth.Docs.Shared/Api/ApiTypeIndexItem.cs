namespace CodeBeam.UltimateAuth.Docs.Shared;

public sealed record ApiTypeIndexItem
{
    public required string Id { get; init; }

    public required string Uid { get; init; }

    public required string Name { get; init; }

    public required string FullName { get; init; }

    public required string Kind { get; init; }

    public required string Namespace { get; init; }

    public required string AssemblyName { get; init; }

    public required string PackageId { get; init; }

    public required string GroupId { get; init; }

    public required string GroupTitle { get; init; }

    public required int GroupOrder { get; init; }

    public string? Summary { get; init; }

    public required IReadOnlyList<string> TargetFrameworks
    {
        get;
        init;
    }
}
