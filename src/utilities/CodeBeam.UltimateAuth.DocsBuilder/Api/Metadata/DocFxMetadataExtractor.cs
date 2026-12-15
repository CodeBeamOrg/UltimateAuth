using CodeBeam.UltimateAuth.DocsBuilder.Infrastructure;

namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed class DocfxMetadataExtractor
{
    private readonly DocfxConfigurationWriter _configurationWriter = new();

    public async Task<IReadOnlyList<ApiMetadataResult>> ExtractAsync(
        string solutionRoot,
        string workspaceDirectory,
        IReadOnlyList<ApiProject> projects,
        CancellationToken cancellationToken = default)
    {
        var targetFrameworks = projects
            .SelectMany(x => x.TargetFrameworks)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(x => x, StringComparer.Ordinal)
            .ToArray();

        Directory.CreateDirectory(workspaceDirectory);

        var results = new List<ApiMetadataResult>();

        foreach (var targetFramework in targetFrameworks)
        {
            cancellationToken.ThrowIfCancellationRequested();

            ValidateFrameworkName(targetFramework);

            Console.WriteLine($"Extracting API metadata: {targetFramework}");

            var frameworkDirectory = Path.Combine(workspaceDirectory, $"{targetFramework}-{Guid.NewGuid():N}");

            var configurationDirectory = Path.Combine(frameworkDirectory, "configuration");
            var metadataDirectory = Path.Combine(frameworkDirectory, "metadata");

            var configurationPath =
                await _configurationWriter.WriteAsync(
                    solutionRoot,
                    configurationDirectory,
                    metadataDirectory,
                    targetFramework,
                    projects,
                    cancellationToken);

            var result = await ProcessRunner.RunCheckedAsync(
                "dotnet",
                [
                    "tool",
                    "run",
                    "docfx",
                    "metadata",
                    configurationPath
                ],
                solutionRoot,
                cancellationToken);

            Console.WriteLine(result.StandardOutput);

            if (!string.IsNullOrWhiteSpace(result.StandardError))
            {
                Console.WriteLine(result.StandardError);
            }

            if (!Directory.Exists(metadataDirectory))
            {
                throw new InvalidOperationException($"DocFX did not generate metadata for '{targetFramework}'.");
            }

            var metadataFiles = Directory
                .EnumerateFiles(metadataDirectory, "*.yml", SearchOption.AllDirectories)
                .Where(x => !string.Equals(Path.GetFileName(x), "toc.yml", StringComparison.OrdinalIgnoreCase))
                .OrderBy(x => x, StringComparer.Ordinal)
                .ToArray();

            if (metadataFiles.Length == 0)
            {
                throw new InvalidOperationException($"No API metadata files were generated for '{targetFramework}'.");
            }

            results.Add(new ApiMetadataResult(targetFramework, metadataDirectory, metadataFiles));

            Console.WriteLine($"Generated {metadataFiles.Length} metadata files for {targetFramework}.");
        }

        return results;
    }

    private static void ValidateFrameworkName(string targetFramework)
    {
        if (string.IsNullOrWhiteSpace(targetFramework) ||
            !targetFramework.All(x => char.IsAsciiLetterOrDigit(x) ||
                x is '.' or '-' or '_'))
        {
            throw new InvalidOperationException($"Invalid target framework: '{targetFramework}'.");
        }
    }
}

internal sealed record ApiMetadataResult(
    string TargetFramework,
    string MetadataDirectory,
    IReadOnlyList<string> MetadataFiles);
