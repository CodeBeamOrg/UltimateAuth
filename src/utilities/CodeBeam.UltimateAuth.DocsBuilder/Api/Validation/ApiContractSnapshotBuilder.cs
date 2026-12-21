namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed class ApiContractSnapshotBuilder
{
    public ApiContractSnapshot Build(IReadOnlyList<ApiProject> projects, IReadOnlyList<FrameworkApiItem> metadata)
    {
        ArgumentNullException.ThrowIfNull(projects);
        ArgumentNullException.ThrowIfNull(metadata);

        var projectsByAssembly = projects.ToDictionary(
            x => x.AssemblyName,
            StringComparer.Ordinal);

        var entries =
            new Dictionary<ApiContractKey, ApiContractEntry>();

        foreach (var frameworkItem in metadata)
        {
            var item = frameworkItem.Item;

            if (string.Equals(
                item.Type,
                "Namespace",
                StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (string.IsNullOrWhiteSpace(item.Uid))
            {
                throw new InvalidDataException(
                    "An API metadata item has no UID.");
            }

            if (string.IsNullOrWhiteSpace(item.Type))
            {
                throw new InvalidDataException(
                    $"API metadata item '{item.Uid}' has no kind.");
            }

            var assemblies = item.Assemblies
                .Where(projectsByAssembly.ContainsKey)
                .Distinct(StringComparer.Ordinal)
                .ToArray();

            if (assemblies.Length == 0)
            {
                throw new InvalidDataException(
                    $"No package assembly could be resolved " +
                    $"for API item '{item.Uid}' " +
                    $"on '{frameworkItem.TargetFramework}'.");
            }

            foreach (var assembly in assemblies)
            {
                var project = projectsByAssembly[assembly];

                if (!project.TargetFrameworks.Contains(
                    frameworkItem.TargetFramework,
                    StringComparer.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException(
                        $"Unexpected target framework " +
                        $"'{frameworkItem.TargetFramework}' " +
                        $"for assembly '{assembly}'.");
                }

                var entry = CreateEntry(
                    project,
                    frameworkItem);

                var key = new ApiContractKey(
                    entry.TargetFramework,
                    entry.AssemblyName,
                    entry.Uid);

                if (!entries.TryAdd(key, entry))
                {
                    throw new InvalidDataException(
                        $"Duplicate API contract entry: {key}");
                }
            }
        }

        if (entries.Count == 0)
        {
            throw new InvalidDataException(
                "The API contract snapshot is empty.");
        }

        ValidateCoverage(projects, entries);

        var packages = projects
            .Select(x => new ApiContractPackage
            {
                PackageId = x.PackageId,

                AssemblyName = x.AssemblyName,

                TargetFrameworks = x.TargetFrameworks
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .OrderBy(x => x, StringComparer.Ordinal)
                    .ToArray()
            })
            .OrderBy(x => x.PackageId, StringComparer.Ordinal)
            .ToArray();

        return new ApiContractSnapshot
        {
            Packages = packages,
            Entries = entries
        };
    }

    private static ApiContractEntry CreateEntry(
        ApiProject project,
        FrameworkApiItem frameworkItem)
    {
        var item = frameworkItem.Item;

        return new ApiContractEntry
        {
            TargetFramework = frameworkItem.TargetFramework,

            PackageId = project.PackageId,

            AssemblyName = project.AssemblyName,

            Uid = item.Uid,

            Kind = item.Type!,

            Parent = item.Parent,

            Namespace = item.Namespace,

            Signature = NormalizeSignature(
                item.Syntax?.Content),

            Inheritance = item.Inheritance.ToArray(),

            Interfaces = NormalizeSet(item.Implements),

            InheritedMembers = NormalizeSet(
                item.InheritedMembers),

            Parameters = CreateParameters(
                item.Syntax?.Parameters),

            TypeParameters = CreateParameters(
                item.Syntax?.TypeParameters),

            ReturnType = item.Syntax?.Return?.Type
        };
    }

    private static IReadOnlyList<ApiContractParameter>
        CreateParameters(
            IEnumerable<DocFxParameter>? parameters)
    {
        return parameters?
            .Select(x => new ApiContractParameter(
                x.Id,
                x.Type))
            .ToArray() ?? [];
    }

    private static IReadOnlyList<string> NormalizeSet(
        IEnumerable<string> values)
    {
        return values
            .Distinct(StringComparer.Ordinal)
            .OrderBy(x => x, StringComparer.Ordinal)
            .ToArray();
    }

    private static string? NormalizeSignature(
        string? signature)
    {
        if (string.IsNullOrWhiteSpace(signature))
            return null;

        return signature
            .Replace("\r\n", "\n")
            .Replace('\r', '\n')
            .Trim();
    }

    private static void ValidateCoverage(
        IReadOnlyList<ApiProject> projects,
        IReadOnlyDictionary<ApiContractKey, ApiContractEntry> entries)
    {
        var coverage = entries.Keys
            .Select(x => (
                x.AssemblyName,
                x.TargetFramework))
            .ToHashSet();

        foreach (var project in projects)
        {
            foreach (var framework in project.TargetFrameworks)
            {
                if (!coverage.Contains((
                    project.AssemblyName,
                    framework)))
                {
                    throw new InvalidDataException(
                        $"No API contract metadata found for " +
                        $"'{project.AssemblyName}' " +
                        $"on '{framework}'.");
                }
            }
        }
    }
}
