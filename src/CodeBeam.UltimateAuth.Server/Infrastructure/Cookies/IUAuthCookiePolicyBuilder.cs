using Microsoft.AspNetCore.Http;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

public interface IUAuthCookiePolicyBuilder
{
    CookieOptions Build(EffectiveSurrogateTransport delivery, AuthFlowContext context, SurrogateKind kind);
    CookieOptions Build(EffectiveSurrogateTransport delivery, AuthFlowContext context, SurrogateKind kind, HttpContext httpContext)
    {
        ArgumentNullException.ThrowIfNull(httpContext);

        var options = Build(delivery, context, kind);

        if (delivery.Cookie?.SecurePolicy == CookieSecurePolicy.SameAsRequest)
        {
            options.Secure = httpContext.Request.IsHttps;
        }

        return options;
    }
}
