using System.Text.Json;
using CodeBeam.UltimateAuth.Docs.Shared;
using CodeBeam.UltimateAuth.DocsPublisher.Configuration;

namespace CodeBeam.UltimateAuth.DocsPublisher.Publication;

internal sealed class RemoteDocumentationPublisher
{
    public async Task PublishAsync(PublisherOptions options, CancellationToken ct = default)
    {
        var publicationId = options.PublicationId ?? throw new InvalidOperationException("Publication ID is required.");

        DocumentationGenerationId.Validate(publicationId);

        var incomingDirectory = Path.Combine(options.StagingDirectory, publicationId);

        DocumentationBundleChecksums.EnsureNotSymbolicLink(incomingDirectory);

        var descriptorPath = Path.Combine(incomingDirectory, "publication.json");
        var manifestPath = Path.Combine(incomingDirectory, DocumentationManifestStore.FileName);
        var checksumPath = Path.Combine(incomingDirectory, DocumentationBundleChecksums.FileName);

        var bundleDirectory = Path.Combine(incomingDirectory, "bundle");

        var descriptor = await ReadDescriptorAsync(descriptorPath, ct);

        ValidateDescriptor(descriptor, publicationId);

        var manifestHash = await DocumentationBundleChecksums.ComputeFileHashAsync(manifestPath, ct);

        if (!string.Equals(manifestHash, descriptor.ManifestSha256, StringComparison.Ordinal))
        {
            throw new InvalidDataException("Candidate manifest checksum mismatch.");
        }

        var incomingStore = new DocumentationManifestStore(incomingDirectory);

        var incomingManifest = await incomingStore.LoadAsync(ct);

        DocumentationProductionPolicy.Validate(incomingManifest);

        var candidate = incomingManifest.Resolve(descriptor.DocumentationId)
            ?? throw new InvalidDataException("Candidate documentation version is missing.");

        if (!string.Equals(candidate.GenerationId, descriptor.GenerationId, StringComparison.Ordinal))
        {
            throw new InvalidDataException("Candidate generation mismatch.");
        }

        await DocumentationBundleChecksums.ValidateAsync(bundleDirectory, checksumPath, descriptor.BundleChecksumsSha256, ct);

        DocumentationBundleValidator.Validate(bundleDirectory, candidate);

        Directory.CreateDirectory(options.StorageDirectory);

        await using var publicationLock = await DocumentationPublicationLock.AcquireAsync(options.StorageDirectory, ct);

        var activeManifestPath = Path.Combine(options.StorageDirectory, DocumentationManifestStore.FileName);

        var currentHash = File.Exists(activeManifestPath)
            ? await DocumentationBundleChecksums.ComputeFileHashAsync(activeManifestPath, ct)
            : null;

        if (!string.Equals(currentHash, descriptor.ExpectedManifestSha256, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Production manifest changed. Rebuild the publication package.");
        }

        var manifestStore = new DocumentationManifestStore(options.StorageDirectory);

        var currentManifest = await manifestStore.LoadAsync(ct);

        DocumentationProductionPolicy.Validate(currentManifest);

        var updatedManifest = DocumentationVersionManifestUpdater.Upsert(currentManifest, candidate);

        DocumentationProductionPolicy.Validate(updatedManifest);

        EnsureEquivalentManifests(incomingManifest, updatedManifest);

        foreach (var version in updatedManifest.Versions)
        {
            if (string.Equals(version.Id, candidate.Id, StringComparison.Ordinal))
            {
                continue;
            }

            var existingBundle = DocumentationBundlePath.GetDirectory(options.StorageDirectory, version);
            DocumentationBundleValidator.Validate(existingBundle, version);
        }

        var publisher = new DocumentationBundlePublisher();

        await publisher.PublishAsync(
            options.StorageDirectory,
            bundleDirectory,
            candidate,
            currentManifest,
            updatedManifest,
            ct);

        Console.WriteLine($"Publication completed: {publicationId}");
    }

    private static async Task<DocumentationPublicationDescriptor> ReadDescriptorAsync(string path, CancellationToken ct)
    {
        DocumentationBundleChecksums.EnsureNotSymbolicLink(path);

        await using var stream = File.OpenRead(path);

        return await JsonSerializer.DeserializeAsync<DocumentationPublicationDescriptor>(stream, DocumentationJson.Options, ct)
            ?? throw new InvalidDataException("Publication descriptor is empty.");
    }

    private static void ValidateDescriptor(DocumentationPublicationDescriptor descriptor, string publicationId)
    {
        if (descriptor.SchemaVersion != 1)
        {
            throw new NotSupportedException($"Unsupported publication schema: {descriptor.SchemaVersion}");
        }

        if (!string.Equals(descriptor.PublicationId, publicationId, StringComparison.Ordinal))
        {
            throw new InvalidDataException("Publication ID mismatch.");
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(descriptor.DocumentationId);

        DocumentationGenerationId.Validate(descriptor.GenerationId);

        DocumentationBundleChecksums.ValidateHash(descriptor.ManifestSha256);
        DocumentationBundleChecksums.ValidateHash(descriptor.BundleChecksumsSha256);

        if (descriptor.ExpectedManifestSha256 is not null)
        {
            DocumentationBundleChecksums.ValidateHash(descriptor.ExpectedManifestSha256);
        }
    }

    private static void EnsureEquivalentManifests(DocumentationVersionManifest incoming, DocumentationVersionManifest expected)
    {
        if (incoming.SchemaVersion != expected.SchemaVersion || incoming.Versions.Count != expected.Versions.Count)
        {
            throw new InvalidDataException("Publication manifest structure mismatch.");
        }

        foreach (var expectedVersion in expected.Versions)
        {
            var incomingVersion = incoming.Resolve(expectedVersion.Id);

            if (incomingVersion is null ||
                !EqualityComparer<DocumentationVersion>.Default.Equals(incomingVersion, expectedVersion) ||
                !incomingVersion.TargetFrameworks.SequenceEqual(expectedVersion.TargetFrameworks))
            {
                throw new InvalidDataException($"Unexpected documentation manifest change: {expectedVersion.Id}");
            }
        }
    }
}
