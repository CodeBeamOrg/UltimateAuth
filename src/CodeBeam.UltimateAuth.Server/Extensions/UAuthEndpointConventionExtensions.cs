using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Auth;
using Microsoft.AspNetCore.Builder;

namespace CodeBeam.UltimateAuth.Server.Extensions;

internal static class UAuthEndpointConventionExtensions
{
    public static TBuilder RequireUAuthAuthentication<TBuilder>(this TBuilder builder, UAuthValidationRequirement requirement = UAuthValidationRequirement.Standard)
        where TBuilder : IEndpointConventionBuilder
    {
        builder.WithMetadata(new UAuthRequireAuthenticationMetadata(requirement));
        return builder;
    }

    public static TBuilder RequireUAuthHubValidation<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder
    {
        return builder.RequireUAuthAuthentication(UAuthValidationRequirement.HubValidated);
    }
}
