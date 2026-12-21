namespace CodeBeam.UltimateAuth.Docs.Shared;

public static class DocumentationBundlePath
{
    public static string GetRelativePath(DocumentationVersion version)
    {
        ArgumentNullException.ThrowIfNull(version);

        var expectedId = DocumentationVersionPolicy.GetDocumentationId(version.ReleaseVersion);

        if (!string.Equals(
            version.Id,
            expectedId,
            StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Invalid documentation version ID.");
        }

        if (version.GenerationId is null)
        {
            return version.Id;
        }

        DocumentationGenerationId.Validate(version.GenerationId);

        return $"generations/{version.Id}/{version.GenerationId}";
    }

    public static string GetDirectory(string storageRoot, DocumentationVersion version)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(storageRoot);

        var relativePath = GetRelativePath(version);

        return Path.Combine(storageRoot, relativePath.Replace('/', Path.DirectorySeparatorChar));
    }

    public static string GetContentPath(DocumentationVersion version)
    {
        return $"documentation/{GetRelativePath(version)}";
    }
}
