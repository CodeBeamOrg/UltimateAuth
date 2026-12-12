using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.RateLimiting;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class UAuthEndpointValidationClassificationTests
{
    private static readonly HashSet<UAuthEndpoint> StandardEndpoints =
    [
        UAuthEndpoint.Validate,
        UAuthEndpoint.GetMyIdentifiers,
        UAuthEndpoint.ProfileGetSelf,
        UAuthEndpoint.GetMyRoles,
        UAuthEndpoint.GetMyPermissions,
        UAuthEndpoint.AuthorizationCheck
    ];

    public static IEnumerable<object[]> SemiHybridEndpoints =>
        Enum.GetValues<UAuthEndpoint>()
            .Select(endpoint => new object[]
            {
                endpoint,
                StandardEndpoints.Contains(endpoint)
                    ? UAuthValidationRequirement.Standard
                    : UAuthValidationRequirement.HubValidated
            });

    public static IEnumerable<object[]> OtherModeEndpoints =>
        from mode in new[]
        {
            UAuthMode.PureOpaque,
            UAuthMode.Hybrid,
            UAuthMode.PureJwt
        }
        from endpoint in Enum.GetValues<UAuthEndpoint>()
        select new object[] { mode, endpoint };

    [Theory]
    [MemberData(nameof(SemiHybridEndpoints))]
    public void SemiHybrid_ShouldReturnExpectedRequirement(UAuthEndpoint endpoint, UAuthValidationRequirement expected)
    {
        var result = UAuthEndpointValidationClassification.Get(endpoint, UAuthMode.SemiHybrid);
        Assert.Equal(expected, result);
    }

    [Theory]
    [MemberData(nameof(OtherModeEndpoints))]
    public void OtherModes_ShouldUseStandardRequirement(UAuthMode mode, UAuthEndpoint endpoint)
    {
        var result = UAuthEndpointValidationClassification.Get(endpoint, mode);
        Assert.Equal(UAuthValidationRequirement.Standard, result);
    }

    [Fact]
    public void UnclassifiedSemiHybridEndpoint_ShouldDefaultToHubValidated()
    {
        var result = UAuthEndpointValidationClassification.Get((UAuthEndpoint)int.MaxValue, UAuthMode.SemiHybrid);
        Assert.Equal(UAuthValidationRequirement.HubValidated, result);
    }
}
