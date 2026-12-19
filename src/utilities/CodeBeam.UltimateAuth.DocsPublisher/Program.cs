using CodeBeam.UltimateAuth.Docs.Shared;
using CodeBeam.UltimateAuth.DocsPublisher.Configuration;
using CodeBeam.UltimateAuth.DocsPublisher.Publication;

using var cancellationSource = new CancellationTokenSource();

Console.CancelKeyPress += (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    cancellationSource.Cancel();
};

try
{
    var options = PublisherOptions.Parse(args);

    var ct = cancellationSource.Token;

    Console.WriteLine("UltimateAuth Documentation Publisher");
    Console.WriteLine($"Storage: {options.StorageDirectory}");

    if (options.ListSnapshots)
    {
        var history = new DocumentationManifestHistory(options.StorageDirectory);

        var snapshots = history.GetSnapshotIds();

        if (snapshots.Count == 0)
        {
            Console.WriteLine("No manifest snapshots found.");
            return 0;
        }

        foreach (var snapshotId in snapshots)
        {
            ct.ThrowIfCancellationRequested();

            var manifest = await history.LoadAsync(snapshotId, ct);
            var releases = string.Join(", ", manifest.Versions.Select(version => version.ReleaseVersion));

            Console.WriteLine($"{snapshotId}  {releases}");
        }

        return 0;
    }

    if (options.SnapshotId is not null)
    {
        var rollbackService = new DocumentationRollbackService();
        await rollbackService.RollbackAsync(options.StorageDirectory, options.SnapshotId, ct);
        return 0;
    }

    var publisher = new RemoteDocumentationPublisher();
    await publisher.PublishAsync(options, ct);
    return 0;
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine("Documentation operation cancelled.");

    return 130;
}
catch (Exception exception)
{
    Console.Error.WriteLine(exception);
    return 1;
}
