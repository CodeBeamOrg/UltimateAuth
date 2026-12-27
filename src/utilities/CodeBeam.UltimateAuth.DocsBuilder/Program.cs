using CodeBeam.UltimateAuth.Docs.Shared;
using CodeBeam.UltimateAuth.DocsBuilder.Articles;
using CodeBeam.UltimateAuth.DocsBuilder.Build;
using CodeBeam.UltimateAuth.DocsBuilder.Configuration;
using CodeBeam.UltimateAuth.DocsBuilder.Publication;

Console.WriteLine("=== DocsBuilder START ===");

using var cancellationSource = new CancellationTokenSource();

Console.CancelKeyPress += (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    cancellationSource.Cancel();
};

try
{
    if (args.FirstOrDefault() == "--articles")
    {
        if (args.Length != 3 && !(args.Length == 4 && args[3] == "--preview"))
            throw new ArgumentException("Usage: --articles <source-directory> <output-parent> [--preview]");

        ArticleBuilder.Build(args[1], args[2], preview: args.Length == 4);
        return 0;
    }

    if (args.Contains("--export-publication", StringComparer.Ordinal))
    {
        var exportOptions = PublicationExportOptions.Parse(args);

        var exporter = new DocumentationPublicationExporter();

        await exporter.ExportAsync(exportOptions.StorageDirectory, exportOptions.PublicationDirectory, exportOptions.DocumentationId, exportOptions.BaselineManifestPath, cancellationSource.Token);

        return 0;
    }

    if (args.Contains("--list-snapshots", StringComparer.Ordinal))
    {
        var maintenanceOptions = DocumentationMaintenanceOptions.Parse(args);

        var history = new DocumentationManifestHistory(maintenanceOptions.OutputDirectory);

        var snapshots = history.GetSnapshotIds();

        if (snapshots.Count == 0)
        {
            Console.WriteLine("No manifest snapshots found.");
        }
        else
        {
            foreach (var snapshot in snapshots)
            {
                Console.WriteLine(snapshot);
            }
        }

        return 0;
    }

    if (args.Contains("--rollback", StringComparer.Ordinal))
    {
        var maintenanceOptions = DocumentationMaintenanceOptions.Parse(args);

        var rollbackService = new DocumentationRollbackService();

        await rollbackService.RollbackAsync(maintenanceOptions.OutputDirectory, maintenanceOptions.SnapshotId!, cancellationSource.Token);

        return 0;
    }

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
