using CodeBeam.UltimateAuth.Docs.Shared;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed class ApiPackageCatalog
{
    public int SchemaVersion { get; init; } = 1;

    public Dictionary<string, ApiPackageGroup> Groups
    {
        get;
        init;
    } = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<string, string> ProjectGroups
    {
        get;
        init;
    } = new(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<string> ExcludedProjects
    {
        get;
        init;
    } = [];

    public static async Task<ApiPackageCatalog> LoadAsync(string path, CancellationToken ct = default)
    {
        await using var stream = File.OpenRead(path);

        var catalog = await JsonSerializer.DeserializeAsync<ApiPackageCatalog>(stream, DocumentationJson.Options, ct);

        if (catalog is null)
        {
            throw new InvalidDataException("API package catalog is empty.");
        }

        catalog.Validate();

        return catalog;
    }

    public bool IsExcluded(string projectName)
    {
        return ExcludedProjects.Contains(projectName, StringComparer.OrdinalIgnoreCase);
    }

    public (string Id, ApiPackageGroup Group) ResolveGroup(string sourceDirectory, string projectPath)
    {
        var projectName = Path.GetFileNameWithoutExtension(projectPath);

        var groupId = ProjectGroups.FirstOrDefault(x => string.Equals(x.Key, projectName, StringComparison.OrdinalIgnoreCase)).Value;

        if (groupId is null)
        {
            var relativePath = Path.GetRelativePath(sourceDirectory, projectPath);

            groupId = relativePath.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)[0];
        }

        foreach (var entry in Groups)
        {
            if (string.Equals(entry.Key, groupId, StringComparison.OrdinalIgnoreCase))
            {
                return (entry.Key, entry.Value);
            }
        }

        throw new InvalidOperationException($"No API reference group is configured for project '{projectName}'.");
    }

    private void Validate()
    {
        if (SchemaVersion != 1)
        {
            throw new NotSupportedException($"Unsupported API catalog schema: {SchemaVersion}.");
        }

        if (Groups is null || Groups.Count == 0 || ProjectGroups is null || ExcludedProjects is null)
        {
            throw new InvalidDataException("API package catalog is invalid.");
        }

        var groupIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var entry in Groups)
        {
            if (!groupIds.Add(entry.Key))
            {
                throw new InvalidDataException($"Duplicate API group: '{entry.Key}'.");
            }

            ArgumentException.ThrowIfNullOrWhiteSpace(entry.Key);
            ArgumentNullException.ThrowIfNull(entry.Value);
            ArgumentException.ThrowIfNullOrWhiteSpace(entry.Value.Title);
        }

        foreach (var mapping in ProjectGroups)
        {
            if (!groupIds.Contains(mapping.Value))
            {
                throw new InvalidDataException($"Unknown API group '{mapping.Value}' for project '{mapping.Key}'.");
            }
        }
    }
}

internal sealed record ApiPackageGroup
{
    public required string Title { get; init; }

    public int Order { get; init; } = 999;
}
