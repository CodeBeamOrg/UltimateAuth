using NuGet.Versioning;

namespace CodeBeam.UltimateAuth.Docs.Shared;

public sealed record DocumentationVersionManifest
{
    public int SchemaVersion { get; init; } = 1;

    public IReadOnlyList<DocumentationVersion> Versions { get; init; } = [];

    public DocumentationVersion? GetLatestStable()
    {
        return Versions
            .Where(x => x.Channel == DocumentationChannel.Stable)
            .OrderByDescending(x => NuGetVersion.Parse(x.ReleaseVersion), VersionComparer.VersionRelease)
            .FirstOrDefault();
    }

    public DocumentationVersion? GetPreview()
    {
        return Versions.SingleOrDefault(x => x.Channel == DocumentationChannel.Preview);
    }

    public DocumentationVersion? Resolve(string? versionId)
    {
        if (string.IsNullOrWhiteSpace(versionId) ||
            string.Equals(versionId, DocumentationVersionPolicy.LatestId, StringComparison.OrdinalIgnoreCase))
        {
            return GetLatestStable();
        }

        return Versions.SingleOrDefault(x => string.Equals(x.Id, versionId, StringComparison.OrdinalIgnoreCase));
    }

    public IReadOnlyList<DocumentationVersion> GetOrderedVersions()
    {
        return Versions
            .OrderBy(x => x.Channel)
            .ThenByDescending(x => NuGetVersion.Parse(x.ReleaseVersion), VersionComparer.VersionRelease)
            .ToArray();
    }
}
