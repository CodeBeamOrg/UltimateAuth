using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Client.Abstractions;

public interface IApplicationProfileDetector
{
    UAuthApplicationProfile Detect(IServiceProvider services);
}
