namespace CodeBeam.UltimateAuth.DocsBuilder.Infrastructure;

internal sealed class DocumentationBuildWorkspace : IDisposable
{
    public DocumentationBuildWorkspace(string outputDirectory)
    {
        var outputPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(outputDirectory));

        var parent = Path.GetDirectoryName(outputPath)
            ?? throw new InvalidOperationException("Invalid documentation output directory.");

        Directory.CreateDirectory(parent);

        RootDirectory = Path.Combine(parent, $".documentation-build-{Guid.NewGuid():N}");

        Directory.CreateDirectory(RootDirectory);
    }

    public string RootDirectory { get; }

    public string GuidesDirectory => Path.Combine(RootDirectory, "docs");

    public string ApiDirectory => Path.Combine(RootDirectory, "api");

    public void PreserveGuides(string sourceDirectory)
    {
        CopyDirectory(sourceDirectory, GuidesDirectory);
    }

    public void PreserveApiReference(string sourceDirectory)
    {
        CopyDirectory(sourceDirectory, ApiDirectory);
    }

    private static void CopyDirectory(string source, string destination)
    {
        if (!Directory.Exists(source))
        {
            throw new DirectoryNotFoundException(source);
        }

        Directory.CreateDirectory(destination);

        foreach (var file in Directory.EnumerateFiles(source))
        {
            File.Copy(file, Path.Combine(destination, Path.GetFileName(file)), overwrite: false);
        }

        foreach (var directory in Directory.EnumerateDirectories(source))
        {
            CopyDirectory(directory, Path.Combine(destination, Path.GetFileName(directory)));
        }
    }

    public void Dispose()
    {
        if (Directory.Exists(RootDirectory))
        {
            Directory.Delete(RootDirectory, recursive: true);
        }
    }
}
