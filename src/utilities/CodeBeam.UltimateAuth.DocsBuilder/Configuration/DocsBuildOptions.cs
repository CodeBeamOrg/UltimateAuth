using CodeBeam.UltimateAuth.Docs.Shared;

namespace CodeBeam.UltimateAuth.DocsBuilder.Configuration;

internal sealed record DocsBuildOptions
{
    public required string SolutionRoot { get; init; }

    public required string ReleaseRoot { get; init; }

    public required string SourceDirectory { get; init; }

    public required string OutputDirectory { get; init; }

    public required string ReleaseVersion { get; init; }

    public required string ReleaseCommitSha { get; init; }

    public required string DocumentationCommitSha { get; init; }

    public required string ApiSourceRoot { get; init; }

    public required string ApiReferenceCommitSha { get; init; }

    public DocumentationBuildMode Mode { get; init; }

    public bool StrictRevisionValidation { get; init; }

    public bool BuildGuides => Mode is DocumentationBuildMode.Full or DocumentationBuildMode.GuidesOnly;

    public bool BuildApiReference => Mode is DocumentationBuildMode.Full or DocumentationBuildMode.ApiOnly;

    public bool RequiresApiContractValidation => BuildApiReference && !string.Equals(ReleaseCommitSha, ApiReferenceCommitSha, StringComparison.OrdinalIgnoreCase);

    public string DocumentationId => DocumentationVersionPolicy.GetDocumentationId(ReleaseVersion);

    public string ApiCatalogPath => Path.Combine(SolutionRoot, "docs", "api-reference", "packages.json");

    public string ApiWorkspaceDirectory => Path.Combine(SolutionRoot, "artifacts", "api-metadata");

    public static DocsBuildOptions Parse(string[] args)
    {
        var solutionRoot = Path.GetFullPath(GetArgument(args, "--solutionDir") ?? FindSolutionRoot());

        var releaseRoot = Path.GetFullPath(GetArgument(args, "--releaseSourceDir") ?? solutionRoot);

        var releaseCommitSha = GetRequiredArgument(args, "--releaseCommit");

        var apiSourceRoot = Path.GetFullPath(GetArgument(args, "--apiSourceDir") ?? releaseRoot);

        var apiReferenceCommitSha = GetArgument(args, "--apiCommit") ?? releaseCommitSha;

        var options = new DocsBuildOptions
        {
            SolutionRoot = solutionRoot,
            ReleaseRoot = releaseRoot,
            ReleaseCommitSha = releaseCommitSha,
            ApiSourceRoot = apiSourceRoot,
            ApiReferenceCommitSha = apiReferenceCommitSha,

            SourceDirectory = Path.GetFullPath(GetArgument(args, "--sourceDir") ?? Path.Combine(solutionRoot, "docs", "content")),
            OutputDirectory = Path.GetFullPath(GetArgument(args, "--outputDir") ?? Path.Combine(solutionRoot, "artifacts", "documentation")),

            ReleaseVersion = GetRequiredArgument(args, "--releaseVersion"),
            DocumentationCommitSha = GetRequiredArgument(args, "--documentationCommit"),

            Mode = ParseMode(GetArgument(args, "--mode") ?? "full"),

            StrictRevisionValidation = args.Contains("--strictRevisionValidation", StringComparer.Ordinal)
        };

        if (args.Contains("--includeApiReference", StringComparer.Ordinal))
        {
            throw new ArgumentException("--includeApiReference has been removed. Use --mode full or --mode api-only.");
        }

        options.Validate();

        return options;
    }

    private void Validate()
    {
        DocumentationVersionPolicy.ParseSupportedVersion(ReleaseVersion);

        EnsureDirectoryExists(SolutionRoot);

        if (BuildGuides)
        {
            EnsureDirectoryExists(SourceDirectory);
            EnsureSeparateDirectories(SourceDirectory, OutputDirectory);
        }

        if (BuildApiReference)
        {
            EnsureDirectoryExists(ReleaseRoot);
            EnsureDirectoryExists(ApiSourceRoot);

            var releaseSourceDirectory = Path.Combine(ReleaseRoot, "src");
            var apiSourceDirectory = Path.Combine(ApiSourceRoot, "src");

            EnsureDirectoryExists(releaseSourceDirectory);
            EnsureDirectoryExists(apiSourceDirectory);

            EnsureSeparateDirectories(releaseSourceDirectory, OutputDirectory);
            EnsureSeparateDirectories(apiSourceDirectory, OutputDirectory);

            if (!File.Exists(ApiCatalogPath))
            {
                throw new FileNotFoundException("API package catalog not found.", ApiCatalogPath);
            }
        }
    }

    private static DocumentationBuildMode ParseMode(string value)
    {
        return value.ToLowerInvariant() switch
        {
            "full" => DocumentationBuildMode.Full,
            "guides-only" => DocumentationBuildMode.GuidesOnly,
            "api-only" => DocumentationBuildMode.ApiOnly,

            _ => throw new ArgumentException($"Unsupported documentation build mode: {value}")
        };
    }

    private static void EnsureDirectoryExists(string path)
    {
        if (!Directory.Exists(path))
        {
            throw new DirectoryNotFoundException($"Directory not found: {path}");
        }
    }

    private static void EnsureSeparateDirectories(string source, string output)
    {
        if (IsSameOrChild(source, output) ||
            IsSameOrChild(output, source))
        {
            throw new InvalidOperationException("Source and output directories must not overlap.");
        }
    }

    private static bool IsSameOrChild(string parent, string candidate)
    {
        var relative = Path.GetRelativePath(parent, candidate);

        return relative == "." ||
            (!Path.IsPathRooted(relative) &&
             relative != ".." &&
             !relative.StartsWith($"..{Path.DirectorySeparatorChar}", StringComparison.Ordinal));
    }

    private static string GetRequiredArgument(string[] args, string name)
    {
        return GetArgument(args, name) ?? throw new ArgumentException($"Required argument missing: {name}");
    }

    private static string? GetArgument(string[] args, string name)
    {
        var index = Array.IndexOf(args, name);

        if (index < 0)
            return null;

        if (index == args.Length - 1 ||
            string.IsNullOrWhiteSpace(args[index + 1]) ||
            args[index + 1].StartsWith("--", StringComparison.Ordinal))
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
