using NuGet.Versioning;

namespace CodeBeam.UltimateAuth.Docs.Shared;

public static class DocumentationVersionPolicy
{
    public const string PreviewId = "preview";

    public const string LatestId = "latest";

    public static NuGetVersion MinimumSupportedVersion { get; } = new(0, 2, 0);

    public static bool IsSupported(string? releaseVersion)
    {
        if (!NuGetVersion.TryParse(releaseVersion, out var version))
        {
            return false;
        }

        return IsSupported(version);
    }

    public static bool IsSupported(NuGetVersion version)
    {
        ArgumentNullException.ThrowIfNull(version);

        return version.Version >= MinimumSupportedVersion.Version && version.Version.Revision <= 0;
    }

    public static string GetDocumentationId(string releaseVersion)
    {
        var version = ParseSupportedVersion(releaseVersion);

        return version.IsPrerelease
            ? PreviewId
            : FormattableString.Invariant($"{version.Major}.{version.Minor}");
    }

    public static DocumentationChannel GetChannel(string releaseVersion)
    {
        var version = ParseSupportedVersion(releaseVersion);

        return version.IsPrerelease
            ? DocumentationChannel.Preview
            : DocumentationChannel.Stable;
    }

    public static NuGetVersion ParseSupportedVersion(string releaseVersion)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(releaseVersion);

        if (!NuGetVersion.TryParse(releaseVersion, out var version))
        {
            throw new ArgumentException($"Invalid release version: '{releaseVersion}'.", nameof(releaseVersion));
        }

        if (!IsSupported(version))
        {
            throw new NotSupportedException($"Documentation is not supported for release '{releaseVersion}'.");
        }

        return version;
    }
}
