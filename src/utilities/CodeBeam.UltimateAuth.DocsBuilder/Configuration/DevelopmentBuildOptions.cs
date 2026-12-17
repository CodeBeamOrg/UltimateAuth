namespace CodeBeam.UltimateAuth.DocsBuilder.Configuration;

internal sealed record DevelopmentBuildOptions
{
    public required string SolutionRoot { get; init; }

    public required string SourceDirectory { get; init; }

    public required string OutputDirectory { get; init; }

    public required string ReleaseArtifactDirectory { get; init; }

    public bool IncludeApiReference { get; init; }

    public string ApiCatalogPath => Path.Combine(
        SolutionRoot,
        "docs",
        "api-reference",
        "packages.json");

    public string ApiWorkspaceDirectory => Path.Combine(
        SolutionRoot,
        "artifacts",
        "api-metadata-dev");

    public static DevelopmentBuildOptions Parse(string[] args)
    {
        var solutionRoot = Path.GetFullPath(
            GetArgument(args, "--solutionDir")
            ?? FindSolutionRoot());

        var options = new DevelopmentBuildOptions
        {
            SolutionRoot = solutionRoot,

            SourceDirectory = Path.Combine(
                solutionRoot,
                "docs",
                "content"),

            OutputDirectory = Path.Combine(
                solutionRoot,
                "artifacts",
                "documentation-dev"),

            ReleaseArtifactDirectory = Path.Combine(
                solutionRoot,
                "artifacts",
                "documentation"),

            IncludeApiReference = args.Contains(
                "--include-api",
                StringComparer.Ordinal)
        };

        if (!Directory.Exists(options.SourceDirectory))
        {
            throw new DirectoryNotFoundException(options.SourceDirectory);
        }

        return options;
    }

    private static string? GetArgument(
        string[] args,
        string name)
    {
        var index = Array.IndexOf(args, name);

        if (index < 0)
            return null;

        if (index + 1 >= args.Length ||
            args[index + 1].StartsWith("--"))
        {
            throw new ArgumentException($"Missing value for '{name}'.");
        }

        return args[index + 1];
    }

    private static string FindSolutionRoot()
    {
        var directory = new DirectoryInfo(
            AppContext.BaseDirectory);

        while (directory is not null)
        {
            if (File.Exists(Path.Combine(
                    directory.FullName,
                    "Directory.Build.props")) &&
                Directory.Exists(Path.Combine(
                    directory.FullName,
                    "docs",
                    "content")))
            {
                return directory.FullName;
            }

            directory = directory.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate the UltimateAuth solution root.");
    }
}
