namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed record ApiContractSnapshot
{
    public required IReadOnlyList<ApiContractPackage> Packages
    {
        get;
        init;
    }

    public required IReadOnlyDictionary<ApiContractKey, ApiContractEntry>
        Entries
    {
        get;
        init;
    }
}

internal sealed record ApiContractPackage
{
    public required string PackageId { get; init; }

    public required string AssemblyName { get; init; }

    public required IReadOnlyList<string> TargetFrameworks
    {
        get;
        init;
    }
}
