using CodeBeam.UltimateAuth.Docs.Shared;

namespace CodeBeam.UltimateAuth.DocsPublisher.Configuration;

internal sealed record PublisherOptions
{
    public required string RootDirectory { get; init; }

    public string? PublicationId { get; init; }

    public string? SnapshotId { get; init; }

    public bool ListSnapshots { get; init; }

    public string StorageDirectory => Path.Combine(RootDirectory, "documentation");

    public string StagingDirectory => Path.Combine(RootDirectory, "staging");

    public static PublisherOptions Parse(string[] args)
    {
        var root = "/srv/ultimateauth";

        string? publicationId = null;
        string? snapshotId = null;

        var listSnapshots = false;

        var seen = new HashSet<string>(StringComparer.Ordinal);

        for (var i = 0; i < args.Length; i++)
        {
            var argument = args[i];

            if (!seen.Add(argument))
            {
                throw new ArgumentException($"Duplicate argument: {argument}");
            }

            switch (argument)
            {
                case "--root":
                    root = ReadValue(args, ref i);
                    break;

                case "--publication-id":
                    publicationId = ReadValue(args, ref i);
                    break;

                case "--rollback":
                    snapshotId = ReadValue(args, ref i);
                    break;

                case "--list-snapshots":
                    listSnapshots = true;
                    break;

                default:
                    throw new ArgumentException($"Unknown argument: {argument}");
            }
        }

        var operationCount =
            (publicationId is not null ? 1 : 0) +
            (snapshotId is not null ? 1 : 0) +
            (listSnapshots ? 1 : 0);

        if (operationCount != 1)
        {
            throw new ArgumentException("Exactly one publication operation is required.");
        }

        if (publicationId is not null)
        {
            DocumentationGenerationId.Validate(publicationId);
        }

        if (snapshotId is not null)
        {
            DocumentationGenerationId.Validate(snapshotId);
        }

        return new PublisherOptions
        {
            RootDirectory = Path.GetFullPath(root),
            PublicationId = publicationId,
            SnapshotId = snapshotId,
            ListSnapshots = listSnapshots
        };
    }

    private static string ReadValue(string[] args, ref int index)
    {
        if (++index >= args.Length ||
            string.IsNullOrWhiteSpace(args[index]) ||
            args[index].StartsWith("--", StringComparison.Ordinal))
        {
            throw new ArgumentException("Missing argument value.");
        }

        return args[index];
    }
}
