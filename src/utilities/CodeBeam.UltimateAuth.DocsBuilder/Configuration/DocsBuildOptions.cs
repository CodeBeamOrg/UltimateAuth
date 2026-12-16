using CodeBeam.UltimateAuth.Docs.Shared;

namespace CodeBeam.UltimateAuth.DocsBuilder.Configuration;

internal sealed record DocsBuildOptions
{
    public required string SolutionRoot { get; init; }
    public required string ReleaseRoot { get; init; }

    public required string SourceDirectory { get; init; }

    public required string OutputDirectory { get; init; }

    public string? ReleaseVersion { get; init; }

    public string? ReleaseCommitSha { get; init; }

    public string? DocumentationCommitSha { get; init; }

    public bool IncludeApiReference { get; init; }

    public bool StrictRevisionValidation { get; init; }

    public string ApiCatalogPath => Path.Combine(SolutionRoot, "docs", "api-reference", "packages.json");

    public string ApiWorkspaceDirectory => Path.Combine(SolutionRoot, "artifacts", "api-metadata");

    public bool IsVersioned => ReleaseVersion is not null;

    public string? DocumentationId => IsVersioned
        ? DocumentationVersionPolicy.GetDocumentationId(ReleaseVersion!)
        : null;

    public static DocsBuildOptions Parse(string[] args)
    {
        var solutionRoot = Path.GetFullPath(GetArgument(args, "--solutionDir") ?? FindSolutionRoot());

        var releaseRoot = Path.GetFullPath(GetArgument(args, "--releaseSourceDir") ?? solutionRoot);

        var releaseVersion = GetArgument(args, "--releaseVersion");

        if (releaseVersion is not null)
        {
            DocumentationVersionPolicy.ParseSupportedVersion(releaseVersion);
        }

        var sourceDirectory = Path.GetFullPath(GetArgument(args, "--sourceDir") ?? Path.Combine(solutionRoot, "docs", "content"));

        var websiteRoot = Path.Combine(
            solutionRoot,
            "docs",
            "website",
            "CodeBeam.UltimateAuth.Docs.Wasm",
            "CodeBeam.UltimateAuth.Docs.Wasm.Client",
            "wwwroot");

        var outputDirectory = Path.GetFullPath(
            GetArgument(args, "--outputDir")
            ?? (releaseVersion is null
                ? Path.Combine(websiteRoot, "docs")
                : Path.Combine(
                    solutionRoot,
                    "artifacts",
                    "documentation")));

        var options = new DocsBuildOptions
        {
            SolutionRoot = solutionRoot,
            ReleaseRoot = releaseRoot,
            SourceDirectory = sourceDirectory,
            OutputDirectory = outputDirectory,
            ReleaseVersion = releaseVersion,
            ReleaseCommitSha = GetArgument(args, "--releaseCommit"),
            DocumentationCommitSha = GetArgument(args, "--documentationCommit"),
            IncludeApiReference = args.Contains("--includeApiReference", StringComparer.Ordinal),
            StrictRevisionValidation = args.Contains("--strictRevisionValidation", StringComparer.Ordinal),
        };

        options.Validate();

        return options;
    }

    private void Validate()
    {
        if (!Directory.Exists(SolutionRoot))
        {
            throw new DirectoryNotFoundException($"Solution root not found: {SolutionRoot}");
        }

        if (!Directory.Exists(ReleaseRoot))
        {
            throw new DirectoryNotFoundException($"Release root not found: {ReleaseRoot}");
        }

        if (IncludeApiReference && !Directory.Exists(Path.Combine(ReleaseRoot, "src")))
        {
            throw new DirectoryNotFoundException($"Release source directory not found: {ReleaseRoot}");
        }

        if (!Directory.Exists(SourceDirectory))
        {
            throw new DirectoryNotFoundException($"Documentation source not found: {SourceDirectory}");
        }

        if (IncludeApiReference && !IsVersioned)
        {
            throw new InvalidOperationException("API reference generation requires a versioned documentation build.");
        }

        if (StrictRevisionValidation && !IsVersioned)
        {
            throw new InvalidOperationException("Strict revision validation requires a versioned documentation build.");
        }

        if (IsVersioned)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(ReleaseCommitSha);
            ArgumentException.ThrowIfNullOrWhiteSpace(DocumentationCommitSha);
        }

        var relativeOutput = Path.GetRelativePath(SourceDirectory, OutputDirectory);

        if (relativeOutput == "." ||
            (!Path.IsPathRooted(relativeOutput) &&
             relativeOutput != ".." &&
             !relativeOutput.StartsWith($"..{Path.DirectorySeparatorChar}", StringComparison.Ordinal)))
        {
            throw new InvalidOperationException("Output directory must not be inside the documentation source directory.");
        }
    }

    private static string? GetArgument(string[] args, string name)
    {
        var index = Array.IndexOf(args, name);

        if (index < 0)
            return null;

        if (index == args.Length - 1 || string.IsNullOrWhiteSpace(args[index + 1]) || args[index + 1].StartsWith("--"))
        {
            throw new ArgumentException($"Missing value for argument '{name}'.");
        }

        return args[index + 1];
    }

    private static string FindSolutionRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);

        while (directory is not null)
        {
            if (Directory.Exists(Path.Combine(directory.FullName, "docs", "content")))
            {
                return directory.FullName;
            }

            directory = directory.Parent;
        }

        throw new DirectoryNotFoundException("Solution root not found.");
    }
}
