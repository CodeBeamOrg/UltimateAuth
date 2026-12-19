using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed class DocFxMetadataReader
{
    private readonly IDeserializer _deserializer =
        new DeserializerBuilder()
            .WithNamingConvention(CamelCaseNamingConvention.Instance)
            .IgnoreUnmatchedProperties()
            .Build();

    public async Task<IReadOnlyList<FrameworkApiItem>> ReadAsync(
        IReadOnlyList<ApiMetadataResult> metadataResults,
        CancellationToken cancellationToken = default)
    {
        var items = new List<FrameworkApiItem>();

        foreach (var result in metadataResults)
        {
            foreach (var file in result.MetadataFiles)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var content = await File.ReadAllTextAsync(file, cancellationToken);

                if (!content.TrimStart('\uFEFF', ' ', '\r', '\n')
                    .StartsWith("### YamlMime:ManagedReference", StringComparison.Ordinal))
                {
                    continue;
                }

                DocFxMetadataDocument? document;

                try
                {
                    document = _deserializer.Deserialize<DocFxMetadataDocument>(content);
                }
                catch (Exception exception)
                {
                    throw new InvalidDataException($"Failed to deserialize API metadata '{file}'.", exception);
                }

                if (document?.Items is null)
                {
                    continue;
                }

                foreach (var item in document.Items)
                {
                    if (string.IsNullOrWhiteSpace(item.Uid))
                    {
                        throw new InvalidDataException($"API item without UID in '{file}'.");
                    }

                    items.Add(new FrameworkApiItem(result.TargetFramework, item));
                }
            }
        }

        if (items.Count == 0)
        {
            throw new InvalidOperationException("No managed API metadata was found.");
        }

        Console.WriteLine($"Read {items.Count} framework-specific API items.");

        return items;
    }
}
