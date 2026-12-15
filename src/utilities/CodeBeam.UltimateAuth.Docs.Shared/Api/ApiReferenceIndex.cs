namespace CodeBeam.UltimateAuth.Docs.Shared;

public sealed record ApiReferenceIndex
{
    public int SchemaVersion { get; init; } = 1;

    public required IReadOnlyList<string> TargetFrameworks
    {
        get;
        init;
    }

    public required IReadOnlyList<ApiTypeIndexItem> Types
    {
        get;
        init;
    }
}
