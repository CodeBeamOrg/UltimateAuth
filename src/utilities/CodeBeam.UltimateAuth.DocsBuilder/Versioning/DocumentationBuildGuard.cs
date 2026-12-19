using CodeBeam.UltimateAuth.Docs.Shared;
using CodeBeam.UltimateAuth.DocsBuilder.Configuration;

namespace CodeBeam.UltimateAuth.DocsBuilder.Versioning;

internal static class DocumentationBuildGuard
{
    public static void Validate(DocsBuildOptions options, DocumentationVersionManifest manifest)
    {
        var existingVersion = manifest.Resolve(options.DocumentationId);

        if (options.Mode == DocumentationBuildMode.Full)
        {
            return;
        }

        if (existingVersion is null)
        {
            throw new InvalidOperationException(
                "A partial documentation build requires " +
                "an existing documentation version. " +
                "Run a full build first.");
        }

        if (!string.Equals(
            existingVersion.ReleaseVersion,
            options.ReleaseVersion,
            StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                "Partial builds cannot change the release version. " +
                "Run a full build for a new release.");
        }

        if (!string.Equals(
            existingVersion.ReleaseCommitSha,
            options.ReleaseCommitSha,
            StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Partial builds cannot change the release revision.");
        }

        if (options.Mode == DocumentationBuildMode.ApiOnly &&
            !string.Equals(
                existingVersion.DocumentationCommitSha,
                options.DocumentationCommitSha,
                StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "An API-only build cannot change " +
                "the documentation revision.");
        }

        var versionDirectory =
            DocumentationBundlePath.GetDirectory(
                options.OutputDirectory,
                existingVersion);

        var guidesIndex = Path.Combine(
            versionDirectory,
            "docs",
            "docs-index.json");

        var apiIndex = Path.Combine(
            versionDirectory,
            "api",
            "index.json");

        if (options.Mode == DocumentationBuildMode.ApiOnly &&
            !File.Exists(guidesIndex))
        {
            throw new InvalidOperationException(
                "The existing guides index is missing.");
        }

        if (options.Mode == DocumentationBuildMode.GuidesOnly &&
            (!existingVersion.HasApiReference ||
             !File.Exists(apiIndex)))
        {
            throw new InvalidOperationException(
                "The existing API reference is missing. " +
                "Run a full build first.");
        }
    }
}
