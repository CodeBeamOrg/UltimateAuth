namespace CodeBeam.UltimateAuth.Docs.Shared;

public static class DocumentationProductionPolicy
{
    public static void Validate(DocumentationVersionManifest manifest)
    {
        DocumentationVersionManifestValidator.Validate(manifest);

        foreach (var version in manifest.Versions)
        {
            if (!DocumentationGenerationId.IsValid(version.GenerationId))
            {
                throw new InvalidDataException($"Version '{version.Id}' does not have a valid immutable generation.");
            }

            if (!version.HasApiReference)
            {
                throw new InvalidDataException($"Version '{version.Id}' does not contain an API reference.");
            }

            if (version.TargetFrameworks.Count == 0)
            {
                throw new InvalidDataException($"Version '{version.Id}' does not declare target frameworks.");
            }
        }
    }
}
