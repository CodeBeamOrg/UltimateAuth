using CodeBeam.UltimateAuth.DocsBuilder.Infrastructure;

namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed class ApiAssemblyContractValidator
{
    public async Task ValidateAsync(
        string builderRoot,
        IReadOnlyList<ApiAssemblyArtifact> baseline,
        IReadOnlyList<ApiAssemblyArtifact> candidate,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(builderRoot);
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(candidate);

        var baselineAssemblies = CreateLookup(baseline);
        var candidateAssemblies = CreateLookup(candidate);

        ValidateAssemblyCoverage(
            baselineAssemblies,
            candidateAssemblies);

        var failures = new List<string>();

        var keys = baselineAssemblies.Keys
            .OrderBy(x => x.PackageId, StringComparer.Ordinal)
            .ThenBy(x => x.AssemblyName, StringComparer.Ordinal)
            .ThenBy(x => x.TargetFramework, StringComparer.Ordinal);

        foreach (var key in keys)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var expected = baselineAssemblies[key];
            var actual = candidateAssemblies[key];

            Console.WriteLine(
                $"Validating assembly contract: " +
                $"{key.PackageId} [{key.TargetFramework}]");

            var result = await ProcessRunner.RunAsync(
                "dotnet",
                [
                    "tool",
                    "run",
                    "apicompat",
                    "--left",
                    expected.AssemblyPath,
                    "--right",
                    actual.AssemblyPath,
                    "--strict-mode",
                    "--enable-rule-cannot-change-parameter-name",
                    "--enable-rule-attributes-must-match"
                ],
                builderRoot,
                cancellationToken);

            if (!string.IsNullOrWhiteSpace(
                result.StandardOutput))
            {
                Console.WriteLine(result.StandardOutput);
            }

            if (!string.IsNullOrWhiteSpace(
                result.StandardError))
            {
                Console.Error.WriteLine(result.StandardError);
            }

            if (result.ExitCode != 0)
            {
                failures.Add(
                    $"{key.PackageId} " +
                    $"[{key.TargetFramework}] " +
                    $"({key.AssemblyName})");
            }
        }

        if (failures.Count > 0)
        {
            Console.Error.WriteLine(
                "Assembly API contract validation failed:");

            foreach (var failure in failures)
            {
                Console.Error.WriteLine($"  - {failure}");
            }

            throw new InvalidOperationException(
                $"Assembly API contract validation failed " +
                $"for {failures.Count} artifact(s).");
        }

        Console.WriteLine(
            $"Assembly API contract validated successfully. " +
            $"{baselineAssemblies.Count} artifacts compared.");
    }

    private static Dictionary<
        ApiAssemblyArtifactKey,
        ApiAssemblyArtifact> CreateLookup(
        IReadOnlyList<ApiAssemblyArtifact> artifacts)
    {
        if (artifacts.Count == 0)
        {
            throw new InvalidDataException(
                "The assembly artifact collection is empty.");
        }

        return artifacts.ToDictionary(
            x => new ApiAssemblyArtifactKey(
                x.PackageId,
                x.AssemblyName,
                x.TargetFramework));
    }

    private static void ValidateAssemblyCoverage(
        IReadOnlyDictionary<
            ApiAssemblyArtifactKey,
            ApiAssemblyArtifact> baseline,
        IReadOnlyDictionary<
            ApiAssemblyArtifactKey,
            ApiAssemblyArtifact> candidate)
    {
        var removed = baseline.Keys
            .Except(candidate.Keys)
            .ToArray();

        var added = candidate.Keys
            .Except(baseline.Keys)
            .ToArray();

        if (removed.Length == 0 && added.Length == 0)
            return;

        foreach (var key in removed)
        {
            Console.Error.WriteLine(
                $"Missing assembly artifact: {key}");
        }

        foreach (var key in added)
        {
            Console.Error.WriteLine(
                $"Unexpected assembly artifact: {key}");
        }

        throw new InvalidOperationException(
            "Assembly artifact coverage differs " +
            "from the released API contract.");
    }
}
