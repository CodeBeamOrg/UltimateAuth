using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Endpoints;

internal static class UAuthLoginTransportEndpoint
{
    public static IResult Get(HttpContext context, IAuthFlowContextAccessor accessor)
    {
        var response = accessor.Current.Response;

        var sessionHeader = response.SessionIdTransport.Mode == SurrogateTransport.Header;

        var accessHeader = response.AccessTokenTransport.Mode == SurrogateTransport.Header;

        context.Response.Headers.CacheControl = "no-store";

        return Results.Ok(new
        {
            Supported = !sessionHeader,

            // Native navigation cannot capture response headers.
            NavigationSupported = !sessionHeader && !accessHeader,

            AccessTokenInHeader = accessHeader
        });
    }
}
