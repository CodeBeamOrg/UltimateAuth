namespace CodeBeam.UltimateAuth.Docs.Shared;

public sealed record ApiSignature
{
    public required string Content { get; init; }

    public required IReadOnlyList<string> TargetFrameworks
    {
        get;
        init;
    }
}
