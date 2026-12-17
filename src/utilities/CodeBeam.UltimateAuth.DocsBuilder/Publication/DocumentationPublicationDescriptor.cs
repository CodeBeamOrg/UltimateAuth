namespace CodeBeam.UltimateAuth.DocsBuilder.Publication;

internal sealed record DocumentationPublicationDescriptor
{
    public int SchemaVersion { get; init; } = 1;

    public required string PublicationId { get; init; }

    public required string DocumentationId { get; init; }

    public required string GenerationId { get; init; }

    public string? ExpectedManifestSha256 { get; init; }

    public required string ManifestSha256 { get; init; }

    public required string BundleChecksumsSha256 { get; init; }
}
