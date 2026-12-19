namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed record ApiAssemblyArtifact
{
    public required string PackageId { get; init; }

    public required string AssemblyName { get; init; }

    public required string TargetFramework { get; init; }

    public required string AssemblyPath { get; init; }
}

internal sealed record ApiAssemblyArtifactKey(
    string PackageId,
    string AssemblyName,
    string TargetFramework);
