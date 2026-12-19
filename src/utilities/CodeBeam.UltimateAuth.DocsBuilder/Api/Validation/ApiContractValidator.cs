namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed class ApiContractValidator
{
    public void Validate(ApiContractSnapshot baseline, ApiContractSnapshot candidate)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(candidate);

        var differences = new List<string>();

        ComparePackages(
            baseline.Packages,
            candidate.Packages,
            differences);

        CompareEntries(
            baseline.Entries,
            candidate.Entries,
            differences);

        if (differences.Count > 0)
        {
            Console.Error.WriteLine(
                $"API contract validation failed. " +
                $"{differences.Count} difference(s) detected.");

            foreach (var difference in differences)
            {
                Console.Error.WriteLine(
                    $"  - {difference}");
            }

            throw new InvalidOperationException(
                "The candidate API reference does not match " +
                "the released API contract.");
        }

        Console.WriteLine(
            $"API contract validated successfully. " +
            $"{baseline.Packages.Count} packages, " +
            $"{baseline.Entries.Count} framework-specific " +
            "API entries.");
    }

    private static void ComparePackages(
        IReadOnlyList<ApiContractPackage> baseline,
        IReadOnlyList<ApiContractPackage> candidate,
        List<string> differences)
    {
        var baselinePackages = baseline.ToDictionary(
            x => x.PackageId,
            StringComparer.Ordinal);

        var candidatePackages = candidate.ToDictionary(
            x => x.PackageId,
            StringComparer.Ordinal);

        foreach (var packageId in baselinePackages.Keys
            .Except(candidatePackages.Keys, StringComparer.Ordinal)
            .OrderBy(x => x, StringComparer.Ordinal))
        {
            differences.Add(
                $"Removed package: {packageId}");
        }

        foreach (var packageId in candidatePackages.Keys
            .Except(baselinePackages.Keys, StringComparer.Ordinal)
            .OrderBy(x => x, StringComparer.Ordinal))
        {
            differences.Add(
                $"Added package: {packageId}");
        }

        foreach (var packageId in baselinePackages.Keys
            .Intersect(candidatePackages.Keys, StringComparer.Ordinal)
            .OrderBy(x => x, StringComparer.Ordinal))
        {
            var expected = baselinePackages[packageId];
            var actual = candidatePackages[packageId];

            if (!string.Equals(
                expected.AssemblyName,
                actual.AssemblyName,
                StringComparison.Ordinal))
            {
                differences.Add(
                    $"Assembly changed for package '{packageId}': " +
                    $"'{expected.AssemblyName}' -> " +
                    $"'{actual.AssemblyName}'.");
            }

            if (!new HashSet<string>(
                expected.TargetFrameworks,
                StringComparer.OrdinalIgnoreCase)
                .SetEquals(actual.TargetFrameworks))
            {
                differences.Add(
                    $"Target frameworks changed for " +
                    $"package '{packageId}'.");
            }
        }
    }

    private static void CompareEntries(
        IReadOnlyDictionary<ApiContractKey, ApiContractEntry> baseline,
        IReadOnlyDictionary<ApiContractKey, ApiContractEntry> candidate,
        List<string> differences)
    {
        foreach (var key in OrderKeys(
            baseline.Keys.Except(candidate.Keys)))
        {
            differences.Add(
                $"Removed API: {FormatKey(key)}");
        }

        foreach (var key in OrderKeys(
            candidate.Keys.Except(baseline.Keys)))
        {
            differences.Add(
                $"Added API: {FormatKey(key)}");
        }

        foreach (var key in OrderKeys(
            baseline.Keys.Intersect(candidate.Keys)))
        {
            CompareEntry(
                key,
                baseline[key],
                candidate[key],
                differences);
        }
    }

    private static void CompareEntry(
        ApiContractKey key,
        ApiContractEntry baseline,
        ApiContractEntry candidate,
        List<string> differences)
    {
        CompareValue(
            key,
            nameof(ApiContractEntry.PackageId),
            baseline.PackageId,
            candidate.PackageId,
            differences);

        CompareValue(
            key,
            nameof(ApiContractEntry.Kind),
            baseline.Kind,
            candidate.Kind,
            differences);

        CompareValue(
            key,
            nameof(ApiContractEntry.Parent),
            baseline.Parent,
            candidate.Parent,
            differences);

        CompareValue(
            key,
            nameof(ApiContractEntry.Namespace),
            baseline.Namespace,
            candidate.Namespace,
            differences);

        CompareValue(
            key,
            nameof(ApiContractEntry.Signature),
            baseline.Signature,
            candidate.Signature,
            differences);

        CompareValue(
            key,
            nameof(ApiContractEntry.ReturnType),
            baseline.ReturnType,
            candidate.ReturnType,
            differences);

        CompareSequence(
            key,
            nameof(ApiContractEntry.Inheritance),
            baseline.Inheritance,
            candidate.Inheritance,
            differences);

        CompareSequence(
            key,
            nameof(ApiContractEntry.Interfaces),
            baseline.Interfaces,
            candidate.Interfaces,
            differences);

        CompareSequence(
            key,
            nameof(ApiContractEntry.InheritedMembers),
            baseline.InheritedMembers,
            candidate.InheritedMembers,
            differences);

        CompareSequence(
            key,
            nameof(ApiContractEntry.Parameters),
            baseline.Parameters,
            candidate.Parameters,
            differences);

        CompareSequence(
            key,
            nameof(ApiContractEntry.TypeParameters),
            baseline.TypeParameters,
            candidate.TypeParameters,
            differences);
    }

    private static void CompareValue(
        ApiContractKey key,
        string property,
        string? expected,
        string? actual,
        List<string> differences)
    {
        if (string.Equals(
            expected,
            actual,
            StringComparison.Ordinal))
        {
            return;
        }

        differences.Add(
            $"{property} changed: {FormatKey(key)}. " +
            $"Expected '{expected ?? "(null)"}', " +
            $"actual '{actual ?? "(null)"}'.");
    }

    private static void CompareSequence<T>(
        ApiContractKey key,
        string property,
        IEnumerable<T> expected,
        IEnumerable<T> actual,
        List<string> differences)
    {
        if (!expected.SequenceEqual(actual))
        {
            differences.Add(
                $"{property} changed: {FormatKey(key)}.");
        }
    }

    private static IEnumerable<ApiContractKey> OrderKeys(
        IEnumerable<ApiContractKey> keys)
    {
        return keys
            .OrderBy(
                x => x.TargetFramework,
                StringComparer.Ordinal)
            .ThenBy(
                x => x.AssemblyName,
                StringComparer.Ordinal)
            .ThenBy(
                x => x.Uid,
                StringComparer.Ordinal);
    }

    private static string FormatKey(
        ApiContractKey key)
    {
        return $"[{key.TargetFramework}] " +
               $"{key.AssemblyName}: {key.Uid}";
    }
}
