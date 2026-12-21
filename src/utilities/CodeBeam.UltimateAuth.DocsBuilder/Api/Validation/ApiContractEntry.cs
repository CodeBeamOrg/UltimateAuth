namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed record ApiContractEntry
{
    public required string TargetFramework { get; init; }

    public required string PackageId { get; init; }

    public required string AssemblyName { get; init; }

    public required string Uid { get; init; }

    public required string Kind { get; init; }

    public string? Parent { get; init; }

    public string? Namespace { get; init; }

    public string? Signature { get; init; }

    public IReadOnlyList<string> Inheritance { get; init; } = [];

    public IReadOnlyList<string> Interfaces { get; init; } = [];

    public IReadOnlyList<string> InheritedMembers { get; init; } = [];

    public IReadOnlyList<ApiContractParameter> Parameters { get; init; } = [];

    public IReadOnlyList<ApiContractParameter> TypeParameters { get; init; } = [];

    public string? ReturnType { get; init; }
}

internal sealed record ApiContractParameter(
    string Name,
    string? Type);

internal sealed record ApiContractKey(
    string TargetFramework,
    string AssemblyName,
    string Uid);
