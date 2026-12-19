namespace CodeBeam.UltimateAuth.Docs.Shared;

public sealed record ApiMemberDocument
{
    public required string Id { get; init; }

    public required string Uid { get; init; }

    public required string Name { get; init; }

    public required string Kind { get; init; }

    public string? Summary { get; init; }

    public string? Remarks { get; init; }

    public IReadOnlyList<string> Examples { get; init; } = [];

    public IReadOnlyList<string> TargetFrameworks
    {
        get;
        init;
    } = [];

    public IReadOnlyList<ApiSignature> Signatures
    {
        get;
        init;
    } = [];

    public IReadOnlyList<ApiParameterDocument> Parameters
    {
        get;
        init;
    } = [];

    public IReadOnlyList<ApiParameterDocument> TypeParameters
    {
        get;
        init;
    } = [];

    public ApiReturnDocument? Returns { get; init; }
}

public sealed record ApiParameterDocument
{
    public required string Name { get; init; }

    public string? Type { get; init; }

    public string? Description { get; init; }
}

public sealed record ApiReturnDocument
{
    public string? Type { get; init; }

    public string? Description { get; init; }
}
