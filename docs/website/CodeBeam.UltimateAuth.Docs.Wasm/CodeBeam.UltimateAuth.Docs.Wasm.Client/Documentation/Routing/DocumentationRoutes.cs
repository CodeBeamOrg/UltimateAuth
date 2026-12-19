namespace CodeBeam.UltimateAuth.Docs.Wasm.Client.Documentation;

public static class DocumentationRoutes
{
    public const string Latest = "latest";

    public const string Preview = "preview";

    public static string Guides(string? versionId = null, string? slug = null)
    {
        var root = IsLatest(versionId) ? "/docs" : $"/docs/{Uri.EscapeDataString(versionId!)}";
        return string.IsNullOrWhiteSpace(slug) ? root : $"{root}/{slug.Trim('/')}";
    }

    public static string Api(string? versionId = null)
    {
        return IsLatest(versionId) ? "/api" : $"/api/{Uri.EscapeDataString(versionId!)}";
    }

    public static string ApiType(string? versionId, string assemblyName, string uid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(assemblyName);
        ArgumentException.ThrowIfNullOrWhiteSpace(uid);

        return $"{Api(versionId)}/" +
               $"{Uri.EscapeDataString(assemblyName)}/" +
               $"{Uri.EscapeDataString(uid)}";
    }

    public static bool IsLatest(string? versionId)
    {
        return string.IsNullOrWhiteSpace(versionId) || string.Equals(versionId, Latest, StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsVersionId(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return false;

        if (string.Equals(value, Preview, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(value, Latest, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var parts = value.Split('.');

        return parts.Length == 2 &&
               parts.All(x => x.Length > 0 &&
                   x.All(char.IsAsciiDigit));
    }

    public static DocumentationRoute Parse(string path)
    {
        var segments = path
            .Split('?', '#')[0]
            .Split('/', StringSplitOptions.RemoveEmptyEntries);

        if (segments.Length == 0)
        {
            return new DocumentationRoute(DocumentationSection.Guides, Latest, null);
        }

        var section = string.Equals(
            segments[0],
            "api",
            StringComparison.OrdinalIgnoreCase)
                ? DocumentationSection.Api
                : DocumentationSection.Guides;

        var hasVersion = segments.Length > 1 && IsVersionId(segments[1]);

        var versionId = hasVersion
            ? segments[1].ToLowerInvariant()
            : Latest;

        var contentStart = hasVersion ? 2 : 1;

        var contentPath = segments.Length > contentStart
            ? string.Join("/", segments.Skip(contentStart))
            : null;

        return new DocumentationRoute(section, versionId, contentPath);
    }
}

public enum DocumentationSection
{
    Guides,
    Api
}

public sealed record DocumentationRoute(
    DocumentationSection Section,
    string VersionId,
    string? ContentPath);
