namespace CodeBeam.UltimateAuth.Docs.Wasm.Documentation;

internal static class DocumentationStoragePathResolver
{
    public static string Resolve(WebApplication app)
    {
        var configuredPath = app.Configuration["Documentation:StoragePath"];

        if (!string.IsNullOrWhiteSpace(configuredPath))
        {
            return Path.GetFullPath(configuredPath, app.Environment.ContentRootPath);
        }

        if (!app.Environment.IsDevelopment())
        {
            throw new InvalidOperationException("Documentation:StoragePath must be configured outside the Development environment.");
        }

        var repositoryRoot = FindRepositoryRoot(app.Environment.ContentRootPath);

        return Path.Combine(repositoryRoot, "artifacts", "documentation");
    }

    private static string FindRepositoryRoot(string startPath)
    {
        var directory = new DirectoryInfo(startPath);

        while (directory is not null)
        {
            if (File.Exists(Path.Combine(directory.FullName, "Directory.Build.props")) &&
                Directory.Exists(Path.Combine(directory.FullName, "docs", "content")))
            {
                return directory.FullName;
            }

            directory = directory.Parent;
        }

        throw new DirectoryNotFoundException("UltimateAuth repository root could not be located.");
    }
}
