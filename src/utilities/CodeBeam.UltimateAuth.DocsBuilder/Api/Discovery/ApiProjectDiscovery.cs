using CodeBeam.UltimateAuth.DocsBuilder.Infrastructure;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed class ApiProjectDiscovery
{
    private const string ProjectProperties = "IsPackable,PackageId,AssemblyName,TargetFramework,TargetFrameworks";

    public async Task<IReadOnlyList<ApiProject>> DiscoverAsync(string solutionRoot, ApiPackageCatalog catalog, CancellationToken ct = default)
    {
        var sourceDirectory = Path.Combine(solutionRoot, "src");

        if (!Directory.Exists(sourceDirectory))
        {
            throw new DirectoryNotFoundException($"Source directory not found: {sourceDirectory}");
        }

        var projectFiles = Directory
            .EnumerateFiles(sourceDirectory, "*.csproj", SearchOption.AllDirectories)
            .Where(x => !IsGeneratedPath(sourceDirectory, x))
            .OrderBy(x => x, StringComparer.Ordinal)
            .ToArray();

        var projects = new List<ApiProject>();

        foreach (var projectPath in projectFiles)
        {
            ct.ThrowIfCancellationRequested();

            var projectName = Path.GetFileNameWithoutExtension(projectPath);

            if (catalog.IsExcluded(projectName))
            {
                Console.WriteLine($"API excluded: {projectName}");

                continue;
            }

            var properties = await ReadPropertiesAsync(solutionRoot, projectPath, ct);

            if (!string.Equals(GetProperty(properties, "IsPackable"), "true", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var (groupId, group) = catalog.ResolveGroup(sourceDirectory, projectPath);

            var targetFrameworks = ResolveTargetFrameworks(properties);

            if (targetFrameworks.Count == 0)
            {
                throw new InvalidOperationException($"No target frameworks found for '{projectName}'.");
            }

            var packageId = GetRequiredProperty(properties, "PackageId", projectName);
            var assemblyName = GetRequiredProperty(properties, "AssemblyName", projectName);

            projects.Add(new ApiProject
            {
                Name = projectName,
                ProjectPath = projectPath,
                PackageId = packageId,
                AssemblyName = assemblyName,
                GroupId = groupId,
                GroupTitle = group.Title,
                GroupOrder = group.Order,
                TargetFrameworks = targetFrameworks
            });

            Console.WriteLine($"API discovered: {packageId} [{string.Join(", ", targetFrameworks)}]");
        }

        if (projects.Count == 0)
        {
            throw new InvalidOperationException("No API reference projects were discovered.");
        }

        ValidateProjects(projects);

        return projects
            .OrderBy(x => x.GroupOrder)
            .ThenBy(x => x.GroupId, StringComparer.Ordinal)
            .ThenBy(x => x.PackageId, StringComparer.Ordinal)
            .ToArray();
    }

    private static async Task<Dictionary<string, string>> ReadPropertiesAsync(string solutionRoot, string projectPath, CancellationToken ct)
    {
        var result = await ProcessRunner.RunCheckedAsync(
            "dotnet",
            [
                "msbuild",
                projectPath,
                "-nologo",
                "-p:Configuration=Release",
                $"-getProperty:{ProjectProperties}"
            ],
            solutionRoot,
            ct);

        using var document = JsonDocument.Parse(result.StandardOutput);
        var properties = document.RootElement.GetProperty("Properties");

        return properties
            .EnumerateObject()
            .ToDictionary(x => x.Name, x => x.Value.GetString() ?? "", StringComparer.OrdinalIgnoreCase);
    }

    private static IReadOnlyList<string> ResolveTargetFrameworks(Dictionary<string, string> properties)
    {
        var frameworks = GetProperty(properties, "TargetFrameworks");

        if (string.IsNullOrWhiteSpace(frameworks))
        {
            frameworks = GetProperty(properties, "TargetFramework");
        }

        return frameworks.Split(
                ';',
                StringSplitOptions.RemoveEmptyEntries |
                StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(x => x, StringComparer.Ordinal)
            .ToArray();
    }

    private static string GetProperty(Dictionary<string, string> properties, string name)
    {
        return properties.GetValueOrDefault(name, "");
    }

    private static string GetRequiredProperty(Dictionary<string, string> properties, string name, string projectName)
    {
        var value = GetProperty(properties, name);

        if (string.IsNullOrWhiteSpace(value))
        {
            throw new InvalidOperationException($"MSBuild property '{name}' is missing for project '{projectName}'.");
        }

        return value;
    }

    private static bool IsGeneratedPath(string sourceDirectory, string path)
    {
        var relativePath = Path.GetRelativePath(sourceDirectory, path);

        return relativePath
            .Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            .Any(x => string.Equals(x, "bin", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(x, "obj", StringComparison.OrdinalIgnoreCase));
    }

    private static void ValidateProjects(IReadOnlyList<ApiProject> projects)
    {
        var packageIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var project in projects)
        {
            if (!packageIds.Add(project.PackageId))
            {
                throw new InvalidOperationException($"Duplicate API package ID: '{project.PackageId}'.");
            }
        }
    }
}
