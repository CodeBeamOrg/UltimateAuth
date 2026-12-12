using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.RateLimiting;

namespace CodeBeam.UltimateAuth.Server.Options;

public sealed class UAuthValidationOptions
{
    public UAuthValidationRequirement Default { get; set; } = UAuthValidationRequirement.Standard;

    public Dictionary<UAuthEndpoint, UAuthValidationRequirement> Endpoints { get; set; } = new();

    internal UAuthValidationOptions Clone()
    {
        return new UAuthValidationOptions
        {
            Default = Default,
            Endpoints = new(Endpoints)
        };
    }
}
