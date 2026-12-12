using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.RateLimiting;

namespace CodeBeam.UltimateAuth.Server.Auth;

internal static class UAuthEndpointValidationClassification
{
    public static UAuthValidationRequirement Get(UAuthEndpoint endpoint, UAuthMode mode)
    {
        if (mode != UAuthMode.SemiHybrid)
            return UAuthValidationRequirement.Standard;

        return endpoint switch
        {
            UAuthEndpoint.Validate
                or UAuthEndpoint.GetMyIdentifiers
                or UAuthEndpoint.ProfileGetSelf
                or UAuthEndpoint.GetMyRoles
                or UAuthEndpoint.GetMyPermissions
                or UAuthEndpoint.AuthorizationCheck
                    => UAuthValidationRequirement.Standard,

            _ => UAuthValidationRequirement.HubValidated
        };
    }
}
