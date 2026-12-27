using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

public interface IUAuthCookieManager
{
    void Write(HttpContext context, string name, string value, CookieOptions options);

    bool TryRead(HttpContext context, string name, out string value);

    void Delete(HttpContext context, string name);

    /// <summary>
    /// Expires a cookie using its specified scope.
    /// </summary>
    /// <param name="context">The current HTTP context.</param>
    /// <param name="name">The cookie name.</param>
    /// <param name="options">The cookie deletion options.</param>
    void Delete(HttpContext context, string name, CookieOptions options)
    {
        context.Response.Cookies.Delete(name, options);
    }
}
