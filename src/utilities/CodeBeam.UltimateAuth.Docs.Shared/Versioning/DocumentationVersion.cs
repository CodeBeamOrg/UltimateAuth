namespace CodeBeam.UltimateAuth.Docs.Shared;

public sealed record DocumentationVersion
{
    public required string Id { get; init; }

    public required string ReleaseVersion { get; init; }

    public required DocumentationChannel Channel { get; init; }

    public required string ReleaseCommitSha { get; init; }

    public required string DocumentationCommitSha { get; init; }

    public string? ApiReferenceCommitSha { get; init; }

    public DateTimeOffset PublishedAt { get; init; }

    public IReadOnlyList<string> TargetFrameworks { get; init; } = [];

    public bool HasApiReference { get; init; }

    public string? GenerationId { get; init; }


    public string? GetEffectiveApiReferenceCommitSha()
    {
        if (!HasApiReference)
            return null;

        return ApiReferenceCommitSha ?? ReleaseCommitSha;
    }
}
