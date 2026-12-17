using CodeBeam.UltimateAuth.DocsBuilder.Configuration;
using CodeBeam.UltimateAuth.DocsBuilder.Infrastructure;

namespace CodeBeam.UltimateAuth.DocsBuilder.Versioning;

internal sealed class DocumentationRevisionValidator
{
    private readonly GitRevisionValidator _gitValidator = new();

    public async Task ValidateAsync(DocsBuildOptions options, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (options.BuildApiReference)
        {
            Console.WriteLine(
                "Validating release revision...");

            await _gitValidator.ValidateAsync(
                options.ReleaseRoot,
                options.ReleaseCommitSha,
                options.StrictRevisionValidation,
                ct);

            if (options.StrictRevisionValidation)
            {
                await _gitValidator.ValidateReleaseTagAsync(
                    options.ReleaseRoot,
                    options.ReleaseVersion,
                    options.ReleaseCommitSha,
                    ct);
            }

            Console.WriteLine(
                "Validating API reference revision...");

            await _gitValidator.ValidateAsync(
                options.ApiSourceRoot,
                options.ApiReferenceCommitSha,
                options.StrictRevisionValidation,
                ct);
        }

        if (options.BuildGuides)
        {
            Console.WriteLine(
                "Validating documentation revision...");

            await _gitValidator.ValidateAsync(
                options.SourceDirectory,
                options.DocumentationCommitSha,
                options.StrictRevisionValidation,
                ct);
        }

        if (options.RequiresApiContractValidation)
        {
            Console.WriteLine(
                "API reference source differs from release source. " +
                "API contract validation is required.");
        }

        if (!options.StrictRevisionValidation)
        {
            Console.WriteLine(
                "WARNING: Strict revision validation is disabled. " +
                "Uncommitted source changes may be included.");
        }

        Console.WriteLine("Documentation revisions validated.");
    }
}
