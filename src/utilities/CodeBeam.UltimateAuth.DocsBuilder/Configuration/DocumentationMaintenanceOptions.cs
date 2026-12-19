namespace CodeBeam.UltimateAuth.DocsBuilder.Configuration;

internal sealed record DocumentationMaintenanceOptions
{
    public required string OutputDirectory { get; init; }

    public string? SnapshotId { get; init; }

    public static DocumentationMaintenanceOptions Parse(string[] args)
    {
        var outputDirectory =
            GetArgument(args, "--outputDir")
            ?? throw new ArgumentException(
                "--outputDir is required.");

        return new DocumentationMaintenanceOptions
        {
            OutputDirectory =
                Path.GetFullPath(outputDirectory),

            SnapshotId =
                GetArgument(args, "--rollback")
        };
    }

    private static string? GetArgument(string[] args, string name)
    {
        var index = Array.IndexOf(args, name);

        if (index < 0)
        {
            return null;
        }

        if (index + 1 >= args.Length ||
            args[index + 1].StartsWith("--"))
        {
            throw new ArgumentException(
                $"Missing value for '{name}'.");
        }

        return args[index + 1];
    }
}
