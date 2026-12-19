using NuGet.Versioning;

namespace CodeBeam.UltimateAuth.Docs.Shared;

public static class DocumentationVersionManifestUpdater
{
    public static DocumentationVersionManifest Upsert(DocumentationVersionManifest manifest, DocumentationVersion incomingVersion)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(incomingVersion);

        DocumentationVersionManifestValidator.Validate(manifest);
        DocumentationVersionManifestValidator.ValidateVersion(incomingVersion);

        var existingVersion = manifest.Versions
            .SingleOrDefault(x => string.Equals(x.Id, incomingVersion.Id, StringComparison.Ordinal));

        if (existingVersion is not null)
        {
            ValidateReplacement(existingVersion, incomingVersion);
        }

        var versions = manifest.Versions
            .Where(x => !string.Equals(x.Id, incomingVersion.Id, StringComparison.Ordinal))
            .Append(incomingVersion)
            .OrderBy(x => x.Channel)
            .ThenByDescending(x => NuGetVersion.Parse(x.ReleaseVersion), VersionComparer.VersionRelease)
            .ToArray();

        var updatedManifest = manifest with
        {
            Versions = versions
        };

        DocumentationVersionManifestValidator.Validate(updatedManifest);

        return updatedManifest;
    }

    private static void ValidateReplacement(DocumentationVersion existingVersion, DocumentationVersion incomingVersion)
    {
        if (existingVersion.Channel != incomingVersion.Channel)
        {
            throw new InvalidOperationException("The documentation channel cannot be changed.");
        }

        var existingRelease = NuGetVersion.Parse(existingVersion.ReleaseVersion);
        var incomingRelease = NuGetVersion.Parse(incomingVersion.ReleaseVersion);

        var comparison = VersionComparer.VersionRelease.Compare(incomingRelease, existingRelease);

        if (comparison < 0)
        {
            throw new InvalidOperationException(
                $"Documentation for release " +
                $"'{existingVersion.ReleaseVersion}' cannot be " +
                $"replaced by an older release " +
                $"'{incomingVersion.ReleaseVersion}'.");
        }

        if (incomingVersion.PublishedAt < existingVersion.PublishedAt)
        {
            throw new InvalidOperationException("Documentation cannot be replaced by an older publication.");
        }

        if (comparison == 0)
        {
            ValidateSameReleaseReplacement(existingVersion, incomingVersion);
        }
    }

    private static void ValidateSameReleaseReplacement(DocumentationVersion existingVersion, DocumentationVersion incomingVersion)
    {
        if (!string.Equals(existingVersion.ReleaseCommitSha, incomingVersion.ReleaseCommitSha, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("The release commit cannot be changed for an existing release.");
        }

        if (existingVersion.HasApiReference && !incomingVersion.HasApiReference)
        {
            throw new InvalidOperationException("An existing API reference cannot be removed from the same release.");
        }

        if (existingVersion.HasApiReference)
        {
            var existingFrameworks = new HashSet<string>(existingVersion.TargetFrameworks, StringComparer.OrdinalIgnoreCase);

            if (!existingFrameworks.SetEquals(incomingVersion.TargetFrameworks))
            {
                throw new InvalidOperationException("Target frameworks cannot be changed for an existing release.");
            }
        }
    }
}
