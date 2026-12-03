using Microsoft.AspNetCore.Builder;

namespace CodeBeam.UltimateAuth.Server.Extensions;

[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
public sealed class UAuthHubValidatedAttribute : Attribute
{
}

public static class UAuthHubValidationEndpointExtensions
{
    public static TBuilder RequireUAuthHubValidation<TBuilder>(this TBuilder builder) where TBuilder : IEndpointConventionBuilder
    {
        builder.WithMetadata(new UAuthHubValidatedAttribute());

        // Ensure ASP.NET Core authorization middleware runs.
        builder.RequireAuthorization();

        return builder;
    }
}
