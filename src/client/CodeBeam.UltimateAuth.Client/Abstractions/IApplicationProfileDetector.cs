using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Client.Abstractions;

/// <summary>Identifies the UltimateAuth application profile for the current host.</summary>
public interface IApplicationProfileDetector
{
    /// <summary>Detects the profile to use when the application does not specify one.</summary>
    /// <param name="services">The service provider for the current host.</param>
    /// <returns>The application profile inferred from the host environment.</returns>
    UAuthApplicationProfile Detect(IServiceProvider services);
}
