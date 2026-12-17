namespace CodeBeam.UltimateAuth.Docs.Shared;

public static class DocumentationVersionManifestValidator
{
    public const int SupportedSchemaVersion = 1;

    public static void Validate(DocumentationVersionManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);

        if (manifest.SchemaVersion != SupportedSchemaVersion)
        {
            throw new NotSupportedException($"Unsupported documentation manifest schema version: {manifest.SchemaVersion}.");
        }

        if (manifest.Versions is null)
        {
            throw new InvalidOperationException("Documentation versions must not be null.");
        }

        var versionIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var version in manifest.Versions)
        {
            ValidateVersion(version);

            if (!versionIds.Add(version.Id))
            {
                throw new InvalidOperationException($"Duplicate documentation version ID: '{version.Id}'.");
            }
        }
    }

    public static void ValidateVersion(DocumentationVersion version)
    {
        ArgumentNullException.ThrowIfNull(version);

        ArgumentException.ThrowIfNullOrWhiteSpace(version.Id);
        ArgumentException.ThrowIfNullOrWhiteSpace(version.ReleaseVersion);

        var expectedId = DocumentationVersionPolicy.GetDocumentationId(version.ReleaseVersion);

        if (!string.Equals(version.Id, expectedId, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"Documentation version ID '{version.Id}' " +
                $"does not match the expected ID '{expectedId}'.");
        }

        var expectedChannel = DocumentationVersionPolicy.GetChannel(version.ReleaseVersion);

        if (version.Channel != expectedChannel)
        {
            throw new InvalidOperationException(
                $"Documentation channel '{version.Channel}' " +
                $"does not match the expected channel " +
                $"'{expectedChannel}'.");
        }

        ValidateCommitSha(version.ReleaseCommitSha, nameof(version.ReleaseCommitSha));
        ValidateCommitSha(version.DocumentationCommitSha, nameof(version.DocumentationCommitSha));

        if (version.PublishedAt == default)
        {
            throw new InvalidOperationException("Documentation publication date is required.");
        }

        if (version.ApiReferenceCommitSha is not null)
        {
            if (!version.HasApiReference)
            {
                throw new InvalidOperationException(
                    "An API reference revision cannot be specified " +
                    "when the documentation has no API reference.");
            }

            ValidateCommitSha(version.ApiReferenceCommitSha, nameof(version.ApiReferenceCommitSha));
        }

        if (version.GenerationId is not null && !DocumentationGenerationId.IsValid(version.GenerationId))
        {
            throw new InvalidOperationException($"Invalid generation ID for documentation version '{version.Id}'.");
        }

        ValidateTargetFrameworks(version.TargetFrameworks);
    }

    private static void ValidateCommitSha(string? commitSha, string propertyName)
    {
        if (string.IsNullOrWhiteSpace(commitSha) ||
            commitSha.Length is not (40 or 64) ||
            !commitSha.All(Uri.IsHexDigit))
        {
            throw new InvalidOperationException($"'{propertyName}' must contain a full Git commit SHA.");
        }
    }

    private static void ValidateTargetFrameworks(IReadOnlyList<string> targetFrameworks)
    {
        if (targetFrameworks is null)
        {
            throw new InvalidOperationException("Target frameworks must not be null.");
        }

        var frameworks = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var framework in targetFrameworks)
        {
            if (string.IsNullOrWhiteSpace(framework))
            {
                throw new InvalidOperationException("Target framework must not be empty.");
            }

            if (!frameworks.Add(framework))
            {
                throw new InvalidOperationException($"Duplicate target framework: '{framework}'.");
            }
        }
    }
}
