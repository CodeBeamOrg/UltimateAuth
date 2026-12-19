namespace CodeBeam.UltimateAuth.DocsBuilder.Infrastructure;

internal sealed class GitRevisionValidator
{
    public async Task ValidateAsync(
        string workingDirectory,
        string expectedCommitSha,
        bool requireCleanWorkingTree,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(
            workingDirectory);

        ArgumentException.ThrowIfNullOrWhiteSpace(
            expectedCommitSha);

        var actualCommitSha = await GetHeadCommitAsync(
            workingDirectory,
            cancellationToken);

        if (!string.Equals(
            actualCommitSha,
            expectedCommitSha,
            StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"Git revision mismatch in '{workingDirectory}'. " +
                $"Expected: {expectedCommitSha}. " +
                $"Actual: {actualCommitSha}.");
        }

        if (requireCleanWorkingTree)
        {
            await ValidateCleanWorkingTreeAsync(
                workingDirectory,
                cancellationToken);
        }

        Console.WriteLine($"Git revision verified: {actualCommitSha}");
    }

    public async Task ValidateReleaseTagAsync(
        string workingDirectory,
        string releaseVersion,
        string expectedCommitSha,
        CancellationToken cancellationToken = default)
    {
        var tagName = $"v{releaseVersion}";

        var result = await ProcessRunner.RunCheckedAsync(
            "git",
            [
                "rev-parse",
                "--verify",
                $"refs/tags/{tagName}^{{commit}}"
            ],
            workingDirectory,
            cancellationToken);

        var tagCommitSha = result.StandardOutput.Trim();

        if (!string.Equals(
            tagCommitSha,
            expectedCommitSha,
            StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"Release tag '{tagName}' does not match " +
                $"the expected release commit. " +
                $"Expected: {expectedCommitSha}. " +
                $"Actual: {tagCommitSha}.");
        }

        Console.WriteLine($"Release tag verified: {tagName}");
    }

    private static async Task<string> GetHeadCommitAsync(string workingDirectory, CancellationToken cancellationToken)
    {
        var result = await ProcessRunner.RunCheckedAsync(
            "git",
            [
                "rev-parse",
                "--verify",
                "HEAD"
            ],
            workingDirectory,
            cancellationToken);

        return result.StandardOutput.Trim();
    }

    private static async Task ValidateCleanWorkingTreeAsync(string workingDirectory, CancellationToken cancellationToken)
    {
        var result = await ProcessRunner.RunCheckedAsync(
            "git",
            [
                "status",
                "--porcelain=v1",
                "--untracked-files=all",
                "--ignore-submodules=none"
            ],
            workingDirectory,
            cancellationToken);

        if (!string.IsNullOrWhiteSpace(
            result.StandardOutput))
        {
            throw new InvalidOperationException(
                $"The working tree is not clean: " +
                $"'{workingDirectory}'." +
                Environment.NewLine +
                result.StandardOutput);
        }
    }
}
