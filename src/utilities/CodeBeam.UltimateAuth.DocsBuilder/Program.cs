using CodeBeam.UltimateAuth.DocsBuilder.Build;
using CodeBeam.UltimateAuth.DocsBuilder.Configuration;

Console.WriteLine("=== DocsBuilder START ===");

using var cancellationSource = new CancellationTokenSource();

Console.CancelKeyPress += (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    cancellationSource.Cancel();
};

try
{
    if (args.Contains("--dev", StringComparer.Ordinal))
    {
        var developmentOptions = DevelopmentBuildOptions.Parse(args);
        var developmentService = new DevelopmentDocumentationBuildService();
        await developmentService.BuildAsync(developmentOptions, cancellationSource.Token);
        Console.WriteLine("Development docs build completed.");
        return 0;
    }

    var options = DocsBuildOptions.Parse(args);

    Console.WriteLine($"Build mode: {options.Mode}");
    Console.WriteLine($"Builder root: {options.SolutionRoot}");
    Console.WriteLine($"Release root: {options.ReleaseRoot}");
    Console.WriteLine($"Documentation source: {options.SourceDirectory}");
    Console.WriteLine($"Output directory: {options.OutputDirectory}");
    Console.WriteLine($"Release version: {options.ReleaseVersion}");
    Console.WriteLine($"Documentation ID: {options.DocumentationId}");
    Console.WriteLine($"Strict revision validation: {options.StrictRevisionValidation}");
    Console.WriteLine($"API source root: {options.ApiSourceRoot}");
    Console.WriteLine($"API reference revision: {options.ApiReferenceCommitSha}");

    var buildService = new DocumentationBuildService();

    await buildService.BuildAsync(options, cancellationSource.Token);

    Console.WriteLine("Docs build completed.");

    return 0;
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine("Docs build cancelled.");

    return 130;
}
catch (Exception exception)
{
    Console.Error.WriteLine("Docs build failed.");
    Console.Error.WriteLine(exception);

    return 1;
}
