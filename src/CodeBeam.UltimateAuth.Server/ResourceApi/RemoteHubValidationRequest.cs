using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using Microsoft.Net.Http.Headers;

namespace CodeBeam.UltimateAuth.Server.ResourceApi;

internal static class RemoteHubValidationRequest
{
    private static readonly HashSet<string> ReservedHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        HeaderNames.Cookie, HeaderNames.Host, HeaderNames.Connection, HeaderNames.TransferEncoding,
        HeaderNames.Upgrade, HeaderNames.TE, HeaderNames.Trailer, HeaderNames.KeepAlive,
        HeaderNames.ProxyAuthorization, HeaderNames.Expect, HeaderNames.SetCookie,
        UAuthConstants.Headers.DeviceId, UAuthConstants.Headers.Validation,
        UAuthConstants.Headers.DeviceType, UAuthConstants.Headers.ApplicationProfile
    };

    internal static bool IsHubBaseUrl(string value)
        => Uri.TryCreate(value, UriKind.Absolute, out var uri) &&
           uri.Scheme is "http" or "https" &&
           uri.IsWellFormedOriginalString() &&
           uri.UserInfo.Length == 0 &&
           uri.Query.Length == 0 &&
           uri.Fragment.Length == 0;

    internal static bool IsEndpointBasePath(string value)
        => !string.IsNullOrWhiteSpace(value) &&
           !value.Contains("//", StringComparison.Ordinal) &&
           (value == "/" || value.Trim('/').Split('/').All(segment =>
               segment is not ("" or "." or "..") &&
               segment.All(c => !char.IsWhiteSpace(c) && !char.IsControl(c) &&
                   c is not ('\\' or ':' or '?' or '#' or '%' or '{' or '}'))));

    internal static bool IsToken(string? value)
        => !string.IsNullOrEmpty(value) &&
           value.All(c => char.IsAsciiLetterOrDigit(c) || "!#$%&'*+-.^_`|~".Contains(c));

    internal static bool IsCustomRequestHeader(string? name)
    {
        if (!IsToken(name) || ReservedHeaders.Contains(name!))
            return false;

        using var request = new HttpRequestMessage();
        return request.Headers.TryAddWithoutValidation(name!, "validation");
    }

    internal static bool IsTenantHeader(string? name, string? credentialHeaderName)
        => IsCustomRequestHeader(name) &&
           !string.Equals(name, HeaderNames.Authorization, StringComparison.OrdinalIgnoreCase) &&
           !string.Equals(name, credentialHeaderName, StringComparison.OrdinalIgnoreCase);

    internal static HttpRequestMessage? Create(
        Uri? baseAddress,
        UAuthResourceHubOptions options,
        TenantKey tenant,
        DeviceId? device,
        string credential,
        UAuthValidationRequirement requirement = UAuthValidationRequirement.Standard)
    {
        if (baseAddress is null || !IsEndpointBasePath(options.EndpointBasePath) ||
            ((options.EnableTenantRoute || options.EnableTenantHeader) &&
             (!tenant.IsNormal || !TenantKey.TryParse(tenant.Value, null, out var parsedTenant) || parsedTenant != tenant)) ||
            (device is { } deviceId && (string.IsNullOrEmpty(deviceId.Value) || deviceId.Value.Any(c => c < ' ' || c > '~'))))
        {
            return null;
        }

        var accessToken = requirement == UAuthValidationRequirement.HubValidated;
        var transport = accessToken ? options.AccessTokenTransport : options.SessionTransport;
        var cookieName = accessToken ? options.AccessTokenCookieName : options.SessionCookieName;
        var headerName = accessToken ? HeaderNames.Authorization : options.SessionHeaderName;
        var headerFormat = accessToken ? HeaderValueFormat.Bearer : options.SessionHeaderFormat;

        if (string.IsNullOrEmpty(credential) || credential.Any(c => c <= ' ' || c > '~' || c == ','))
            return null;

        if (transport == SurrogateTransport.Cookie &&
            (!IsToken(cookieName) || credential.Any(c => c is ';' or '"' or '\\')))
        {
            return null;
        }

        if (transport == SurrogateTransport.Header &&
            (!IsCustomRequestHeader(headerName) || !Enum.IsDefined(headerFormat)))
        {
            return null;
        }

        if (options.EnableTenantHeader &&
            !IsTenantHeader(options.TenantHeaderName, transport == SurrogateTransport.Header ? headerName : null))
        {
            return null;
        }

        var path = string.Join("/", options.EndpointBasePath.Trim('/').Split('/').Select(Uri.EscapeDataString));
        if (options.EnableTenantRoute)
            path = UrlComposer.Combine(Uri.EscapeDataString(tenant.Value), path);

        var request = new HttpRequestMessage(
            HttpMethod.Post,
            UrlComposer.Combine(baseAddress.AbsoluteUri, UrlComposer.Combine(path, UAuthConstants.Routes.Validate)));

        var added = transport switch
        {
            SurrogateTransport.Cookie => request.Headers.TryAddWithoutValidation(HeaderNames.Cookie, $"{cookieName}={Uri.EscapeDataString(credential)}"),
            SurrogateTransport.Header => request.Headers.TryAddWithoutValidation(headerName,
                headerFormat == HeaderValueFormat.Bearer ? $"Bearer {credential}" : credential),
            _ => false
        };

        if (!added)
        {
            request.Dispose();
            return null;
        }

        if (options.EnableTenantHeader)
            request.Headers.TryAddWithoutValidation(options.TenantHeaderName, tenant.Value);

        if (device is { } id)
            request.Headers.TryAddWithoutValidation(UAuthConstants.Headers.DeviceId, id.Value);

        if (accessToken)
            request.Headers.TryAddWithoutValidation(UAuthConstants.Headers.Validation, nameof(UAuthValidationRequirement.HubValidated));

        return request;
    }
}
