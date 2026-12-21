using CodeBeam.UltimateAuth.DocsBuilder.Infrastructure;

namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed class ApiAssemblyBuilder
{
    public async Task<IReadOnlyList<ApiAssemblyArtifact>> BuildAsync(
        string sourceRoot,
        IReadOnlyList<ApiProject> projects,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourceRoot);
        ArgumentNullException.ThrowIfNull(projects);

        var artifacts = new List<ApiAssemblyArtifact>();

        foreach (var project in projects)
        {
            cancellationToken.ThrowIfCancellationRequested();

            Console.WriteLine(
                $"Building API assemblies for '{project.PackageId}'...");

            await ProcessRunner.RunCheckedAsync(
                "dotnet",
                [
                    "build",
                    project.ProjectPath,
                    "--configuration",
                    "Release",
                    "--no-incremental",
                    "-p:ContinuousIntegrationBuild=true"
                ],
                sourceRoot,
                cancellationToken);

            foreach (var framework in project.TargetFrameworks)
            {
                var assemblyPath = await ResolveAssemblyPathAsync(
                    sourceRoot,
                    project,
                    framework,
                    cancellationToken);

                artifacts.Add(new ApiAssemblyArtifact
                {
                    PackageId = project.PackageId,
                    AssemblyName = project.AssemblyName,
                    TargetFramework = framework,
                    AssemblyPath = assemblyPath
                });

                Console.WriteLine(
                    $"  [{framework}] {assemblyPath}");
            }
        }

        if (artifacts.Count == 0)
        {
            throw new InvalidOperationException(
                "No API assemblies were generated.");
        }

        Console.WriteLine(
            $"Generated {artifacts.Count} API assembly artifacts.");

        return artifacts;
    }

    private static async Task<string> ResolveAssemblyPathAsync(
        string sourceRoot,
        ApiProject project,
        string targetFramework,
        CancellationToken cancellationToken)
    {
        var result = await ProcessRunner.RunAsync(
            "dotnet",
            [
                "msbuild",
                project.ProjectPath,
                "-nologo",
                "-p:Configuration=Release",
                "-p:ContinuousIntegrationBuild=true",
                $"-p:TargetFramework={targetFramework}",
                "-getProperty:TargetPath"
            ],
            sourceRoot,
            cancellationToken);

        if (result.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"Could not resolve the assembly path for " +
                $"'{project.PackageId}' on '{targetFramework}'." +
                Environment.NewLine +
                result.StandardError);
        }

        var targetPath = result.StandardOutput.Trim();

        if (string.IsNullOrWhiteSpace(targetPath))
        {
            throw new InvalidDataException(
                $"MSBuild returned an empty TargetPath for " +
                $"'{project.PackageId}' on '{targetFramework}'.");
        }

        var projectDirectory = Path.GetDirectoryName(
            Path.GetFullPath(project.ProjectPath, sourceRoot))!;

        var assemblyPath = Path.GetFullPath(
            targetPath,
            projectDirectory);

        if (!File.Exists(assemblyPath))
        {
            throw new FileNotFoundException(
                "The generated API assembly was not found.",
                assemblyPath);
        }

        return assemblyPath;
    }
}
