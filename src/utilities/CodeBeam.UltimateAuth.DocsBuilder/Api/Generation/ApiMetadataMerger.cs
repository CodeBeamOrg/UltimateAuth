using CodeBeam.UltimateAuth.Docs.Shared;

namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed class ApiMetadataMerger
{
    private static readonly HashSet<string> TypeKinds =
        new(StringComparer.OrdinalIgnoreCase)
        {
            "Class",
            "Struct",
            "Interface",
            "Enum",
            "Delegate",
            "Record",
            "RecordStruct"
        };

    public IReadOnlyList<ApiTypeDocument> Merge(IReadOnlyList<ApiProject> projects, IReadOnlyList<FrameworkApiItem> metadata)
    {
        var projectsByAssembly = projects.ToDictionary(x => x.AssemblyName, StringComparer.Ordinal);

        var typeItems = metadata
            .Where(x => IsType(x.Item))
            .SelectMany(x => x.Item.Assemblies
                .Where(projectsByAssembly.ContainsKey)
                .Distinct(StringComparer.Ordinal)
                .Select(assembly => new
                {
                    Assembly = assembly,
                    Metadata = x
                }))
            .GroupBy(x => (x.Assembly, x.Metadata.Item.Uid));

        var membersByParent = metadata
            .Where(x => !IsType(x.Item) && !string.IsNullOrWhiteSpace(x.Item.Parent))
            .ToLookup(x => x.Item.Parent!, StringComparer.Ordinal);

        var documents = new List<ApiTypeDocument>();

        foreach (var group in typeItems)
        {
            var project = projectsByAssembly[group.Key.Assembly];

            var items = group.Select(x => x.Metadata).ToArray();

            var representative = SelectRepresentative(items);

            var type = representative.Item;

            var members = membersByParent[type.Uid]
                .Where(x => x.Item.Assemblies.Contains(project.AssemblyName, StringComparer.Ordinal))
                .GroupBy(x => x.Item.Uid, StringComparer.Ordinal)
                .Select(x => CreateMember(project.AssemblyName, x.ToArray()))
                .OrderBy(x => x.Kind, StringComparer.Ordinal)
                .ThenBy(x => x.Name, StringComparer.Ordinal)
                .ThenBy(x => x.Uid, StringComparer.Ordinal)
                .ToArray();

            documents.Add(new ApiTypeDocument
            {
                Type = new ApiTypeIndexItem
                {
                    Id = ApiDocumentId.Create(project.AssemblyName, type.Uid),
                    Uid = type.Uid,
                    Name = type.Name ?? type.Uid,
                    FullName = type.FullName ?? type.Uid,
                    Kind = type.Type ?? "Unknown",
                    Namespace = type.Namespace ?? "",
                    AssemblyName = project.AssemblyName,
                    PackageId = project.PackageId,
                    GroupId = project.GroupId,
                    GroupTitle = project.GroupTitle,
                    GroupOrder = project.GroupOrder,
                    Summary = type.Summary,
                    TargetFrameworks = GetFrameworks(items)
                },

                Remarks = type.Remarks,
                Examples = type.Example,
                Signatures = GetSignatures(items),
                Inheritance = type.Inheritance,
                Implements = type.Implements,
                InheritedMembers = type.InheritedMembers,
                TypeParameters = MapParameters(type.Syntax?.TypeParameters),
                Members = members
            });
        }

        ValidateCoverage(projects, documents);

        return documents
            .OrderBy(x => x.Type.GroupOrder)
            .ThenBy(x => x.Type.PackageId, StringComparer.Ordinal)
            .ThenBy(x => x.Type.Namespace, StringComparer.Ordinal)
            .ThenBy(x => x.Type.FullName, StringComparer.Ordinal)
            .ThenBy(x => x.Type.Id, StringComparer.Ordinal)
            .ToArray();
    }

    private static ApiMemberDocument CreateMember(string assemblyName, IReadOnlyList<FrameworkApiItem> items)
    {
        var representative = SelectRepresentative(items);
        var member = representative.Item;

        return new ApiMemberDocument
        {
            Id = ApiDocumentId.Create(assemblyName, member.Uid),
            Uid = member.Uid,
            Name = member.Name ?? member.Uid,
            Kind = member.Type ?? "Unknown",
            Summary = member.Summary,
            Remarks = member.Remarks,
            Examples = member.Example,
            TargetFrameworks = GetFrameworks(items),
            Signatures = GetSignatures(items),
            Parameters = MapParameters(member.Syntax?.Parameters),
            TypeParameters = MapParameters(member.Syntax?.TypeParameters),
            Returns = member.Syntax?.Return is { } result
                ? new ApiReturnDocument
                {
                    Type = result.Type,
                    Description = result.Description
                }
                : null
        };
    }

    private static bool IsType(DocFxMetadataItem item)
    {
        return item.Type is not null && TypeKinds.Contains(item.Type);
    }

    private static FrameworkApiItem SelectRepresentative(IReadOnlyList<FrameworkApiItem> items)
    {
        return items
            .OrderByDescending(x => GetFrameworkVersion(x.TargetFramework))
            .ThenByDescending(x => x.TargetFramework, StringComparer.Ordinal)
            .First();
    }

    private static Version GetFrameworkVersion(string framework)
    {
        if (framework.StartsWith("net", StringComparison.OrdinalIgnoreCase))
        {
            var version = framework[3..].Split('-')[0];

            if (Version.TryParse(version, out var parsed))
            {
                return parsed;
            }
        }

        return new Version(0, 0);
    }

    private static IReadOnlyList<string> GetFrameworks(IEnumerable<FrameworkApiItem> items)
    {
        return items
            .Select(x => x.TargetFramework)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(GetFrameworkVersion)
            .ThenBy(x => x, StringComparer.Ordinal)
            .ToArray();
    }

    private static IReadOnlyList<ApiSignature> GetSignatures(
        IEnumerable<FrameworkApiItem> items)
    {
        return items
            .Where(x => !string.IsNullOrWhiteSpace(x.Item.Syntax?.Content))
            .GroupBy(x => x.Item.Syntax!.Content!.Trim(), StringComparer.Ordinal)
            .Select(x => new ApiSignature
            {
                Content = x.Key,
                TargetFrameworks = GetFrameworks(x)
            })
            .OrderBy(x => x.Content, StringComparer.Ordinal)
            .ToArray();
    }

    private static IReadOnlyList<ApiParameterDocument> MapParameters(IEnumerable<DocFxParameter>? parameters)
    {
        return parameters?
            .Select(x => new ApiParameterDocument
            {
                Name = x.Id,
                Type = x.Type,
                Description = x.Description
            })
            .ToArray() ?? [];
    }

    private static void ValidateCoverage(IReadOnlyList<ApiProject> projects, IReadOnlyList<ApiTypeDocument> documents)
    {
        if (documents.Count == 0)
        {
            throw new InvalidOperationException("No API type documents were generated.");
        }

        var ids = new HashSet<string>(StringComparer.Ordinal);

        foreach (var document in documents)
        {
            if (!ids.Add(document.Type.Id))
            {
                throw new InvalidDataException($"Duplicate API type: '{document.Type.Uid}'.");
            }
        }

        foreach (var project in projects)
        {
            var assemblyDocuments = documents
                .Where(x => x.Type.AssemblyName == project.AssemblyName)
                .ToArray();

            foreach (var framework in project.TargetFrameworks)
            {
                if (!assemblyDocuments.Any(x => x.Type.TargetFrameworks.Contains(framework, StringComparer.OrdinalIgnoreCase)))
                {
                    throw new InvalidOperationException($"No API metadata found for '{project.AssemblyName}' on '{framework}'.");
                }
            }
        }
    }
}
