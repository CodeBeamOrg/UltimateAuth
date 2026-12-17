namespace CodeBeam.UltimateAuth.DocsBuilder.Configuration;

internal sealed record PublicationExportOptions
{
    public required string StorageDirectory { get; init; }

    public required string PublicationDirectory { get; init; }

    public required string DocumentationId { get; init; }

    public string? BaselineManifestPath { get; init; }

    public static PublicationExportOptions Parse(string[] args)
    {
        var baselinePath = GetArgument(args, "--baselineManifest");

        return new PublicationExportOptions
        {
            StorageDirectory = Path.GetFullPath(GetRequiredArgument(args, "--outputDir")),
            PublicationDirectory = Path.GetFullPath(GetRequiredArgument(args, "--publicationDir")),
            DocumentationId = GetRequiredArgument(args, "--documentationId"),

            BaselineManifestPath = baselinePath is null
                ? null
                : Path.GetFullPath(baselinePath)
        };
    }

    private static string GetRequiredArgument(string[] args, string name)
    {
        return GetArgument(args, name)
            ?? throw new ArgumentException($"Missing required argument '{name}'.");
    }

    private static string? GetArgument(string[] args, string name)
    {
        var index = Array.IndexOf(args, name);

        if (index < 0)
            return null;

        if (index + 1 >= args.Length || args[index + 1].StartsWith("--"))
        {
            throw new ArgumentException($"Missing value for '{name}'.");
        }

        return args[index + 1];
    }
}
