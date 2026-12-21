using CodeBeam.UltimateAuth.Docs.Shared;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed class DocfxConfigurationWriter
{
    public async Task<string> WriteAsync(
        string solutionRoot,
        string configurationDirectory,
        string metadataDirectory,
        string targetFramework,
        IReadOnlyList<ApiProject> projects,
        CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(configurationDirectory);

        var frameworkProjects = projects
            .Where(x => x.TargetFrameworks.Contains(targetFramework, StringComparer.OrdinalIgnoreCase))
            .OrderBy(x => x.ProjectPath, StringComparer.Ordinal)
            .ToArray();

        if (frameworkProjects.Length == 0)
        {
            throw new InvalidOperationException($"No projects target '{targetFramework}'.");
        }

        var configuration = new
        {
            metadata = new[]
            {
                new
                {
                    src = new[]
                    {
                        new
                        {
                            src = NormalizePath(solutionRoot),

                            files = frameworkProjects
                                .Select(x => NormalizePath(Path.GetRelativePath(solutionRoot, x.ProjectPath)))
                                .ToArray()
                        }
                    },

                    dest = NormalizePath(Path.GetRelativePath(configurationDirectory, metadataDirectory)),

                    properties = new Dictionary<string, string>
                    {
                        ["Configuration"] = "Release",
                        ["TargetFramework"] = targetFramework
                    },

                    disableGitFeatures = false,

                    disableDefaultFilter = false
                }
            }
        };

        var configurationPath = Path.Combine(configurationDirectory, "docfx.json");

        var json = JsonSerializer.Serialize(configuration, DocumentationJson.Options);

        await File.WriteAllTextAsync(configurationPath, json, cancellationToken);

        return configurationPath;
    }

    private static string NormalizePath(string path)
    {
        return path.Replace('\\', '/');
    }
}
