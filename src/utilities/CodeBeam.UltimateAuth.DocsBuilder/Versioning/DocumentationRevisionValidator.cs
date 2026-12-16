using CodeBeam.UltimateAuth.DocsBuilder.Configuration;
using CodeBeam.UltimateAuth.DocsBuilder.Infrastructure;

namespace CodeBeam.UltimateAuth.DocsBuilder.Versioning;

internal sealed class DocumentationRevisionValidator
{
    private readonly GitRevisionValidator _gitValidator = new();

    public async Task ValidateAsync(DocsBuildOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (!options.IsVersioned)
        {
            return;
        }

        Console.WriteLine("Validating release revision...");

        await _gitValidator.ValidateAsync(
            options.ReleaseRoot,
            options.ReleaseCommitSha!,
            options.StrictRevisionValidation,
            cancellationToken);

        Console.WriteLine(
            "Validating documentation revision...");

        await _gitValidator.ValidateAsync(
            options.SourceDirectory,
            options.DocumentationCommitSha!,
            options.StrictRevisionValidation,
            cancellationToken);

        if (options.StrictRevisionValidation)
        {
            await _gitValidator.ValidateReleaseTagAsync(
                options.ReleaseRoot,
                options.ReleaseVersion!,
                options.ReleaseCommitSha!,
                cancellationToken);
        }
        else
        {
            Console.WriteLine(
                "WARNING: Strict revision validation is disabled. " +
                "Uncommitted source changes may be included.");
        }

        Console.WriteLine("Documentation revisions validated.");
    }
}
