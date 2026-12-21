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
            throw new InvalidOperationException("Documentation:StoragePath must be configured outside the development environment.");
        }

        var directory = new DirectoryInfo(app.Environment.ContentRootPath);

        while (directory is not null)
        {
            if (File.Exists(Path.Combine(directory.FullName, "Directory.Build.props")) &&
                Directory.Exists(Path.Combine(directory.FullName, "docs", "content")))
            {
                return Path.Combine(directory.FullName, "artifacts", "documentation-dev");
            }

            directory = directory.Parent;
        }

        throw new DirectoryNotFoundException("Could not resolve development documentation storage.");
    }
}
