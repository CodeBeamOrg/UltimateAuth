namespace CodeBeam.UltimateAuth.DocsBuilder.Infrastructure;

internal static class DocumentationPublicationLock
{
    public static async Task<FileStream> AcquireAsync(string outputDirectory, CancellationToken ct = default)
    {
        var outputPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(outputDirectory));

        var parent = Path.GetDirectoryName(outputPath)
            ?? throw new InvalidOperationException("Invalid documentation output directory.");

        Directory.CreateDirectory(parent);

        var lockPath = Path.Combine(parent, $".{Path.GetFileName(outputPath)}.publication.lock");

        var timeout = TimeSpan.FromMinutes(30);
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();

        Console.WriteLine("Acquiring documentation publication lock...");

        while (true)
        {
            ct.ThrowIfCancellationRequested();

            try
            {
                var stream = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

                Console.WriteLine("Documentation publication lock acquired.");

                return stream;
            }
            catch (IOException) when (stopwatch.Elapsed < timeout)
            {
                await Task.Delay(TimeSpan.FromSeconds(2), ct);
            }
        }
    }
}
