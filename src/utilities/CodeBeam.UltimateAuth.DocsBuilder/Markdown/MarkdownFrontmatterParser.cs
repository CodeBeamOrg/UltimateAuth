namespace CodeBeam.UltimateAuth.DocsBuilder.Markdown;

internal static class MarkdownFrontmatterParser
{
    public static (Dictionary<string, string> Metadata, string Content) Parse(string markdown)
    {
        var metadata = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        if (string.IsNullOrWhiteSpace(markdown))
            return (metadata, string.Empty);

        var lines = markdown
            .Replace("\r\n", "\n")
            .Replace("\r", "\n")
            .Split('\n');

        if (lines[0].Trim() != "---")
            return (metadata, markdown);

        var closingIndex = -1;

        for (var i = 1; i < lines.Length; i++)
        {
            if (lines[i].Trim() == "---")
            {
                closingIndex = i;
                break;
            }

            var parts = lines[i].Split(':', 2, StringSplitOptions.TrimEntries);

            if (parts.Length == 2 && !metadata.TryAdd(parts[0], parts[1]))
                throw new InvalidDataException($"Duplicate Markdown metadata key '{parts[0]}'.");
        }

        if (closingIndex == -1)
        {
            throw new InvalidDataException("Markdown frontmatter is not closed.");
        }

        var content = string.Join("\n", lines.Skip(closingIndex + 1));
        return (metadata, content);
    }

    public static string? ExtractTitle(string markdown)
    {
        using var reader = new StringReader(markdown);

        while (reader.ReadLine() is { } line)
        {
            var trimmed = line.Trim();

            if (trimmed.StartsWith("# "))
                return trimmed[2..].Trim();
        }

        return null;
    }

    public static string NormalizeSlug(string relativePath)
    {
        return Path.ChangeExtension(relativePath, null)!
            .Replace('\\', '/');
    }
}
