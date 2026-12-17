using NuGet.Versioning;

namespace CodeBeam.UltimateAuth.DocsBuilder.Infrastructure;

internal sealed class DevelopmentRevisionProvider
{
    public async Task<string> GetCommitShaAsync(
        string solutionRoot,
        CancellationToken ct = default)
    {
        var result = await ProcessRunner.RunAsync(
            "git",
            ["rev-parse", "--verify", "HEAD"],
            solutionRoot,
            ct);

        if (result.ExitCode != 0)
        {
            throw new InvalidOperationException(
                "Could not resolve the development revision." +
                Environment.NewLine +
                result.StandardError);
        }

        var sha = result.StandardOutput.Trim();

        if (sha.Length is not (40 or 64) ||
            !sha.All(Uri.IsHexDigit))
        {
            throw new InvalidDataException(
                $"Invalid Git commit SHA: {sha}");
        }

        return sha;
    }

    public async Task<string> GetVersionAsync(
        string solutionRoot,
        CancellationToken ct = default)
    {
        var projectPath = Path.Combine(
            solutionRoot,
            "src",
            "CodeBeam.UltimateAuth.Core",
            "CodeBeam.UltimateAuth.Core.csproj");

        var result = await ProcessRunner.RunAsync(
            "dotnet",
            [
                "msbuild",
                projectPath,
                "-nologo",
                "-getProperty:Version"
            ],
            solutionRoot,
            ct);

        if (result.ExitCode != 0)
        {
            throw new InvalidOperationException(
                "Could not resolve the development version." +
                Environment.NewLine +
                result.StandardError);
        }

        var version = NuGetVersion.Parse(
            result.StandardOutput.Trim());

        return FormattableString.Invariant(
            $"{version.Major}.{version.Minor}.{version.Patch}-dev");
    }
}
