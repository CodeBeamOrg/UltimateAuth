using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Domain;

namespace CodeBeam.UltimateAuth.Server.Options;

public sealed class UAuthResourceApiOptions
{
    public UAuthResourceAuthOptions Auth { get; set; } = new();

    public UAuthResourceHubOptions Hub { get; set; } = new();

    public UAuthResourceCorsOptions Cors { get; set; } = new();

    public UAuthMultiTenantOptions MultiTenant { get; set; } = new();

    public UAuthResourceCryptographyOptions Cryptography { get; set; } = new();

    internal UAuthResourceApiOptions Clone() => new()
    {
        Auth = Auth.Clone(),
        Hub = Hub.Clone(),
        Cors = Cors.Clone(),
        MultiTenant = MultiTenant.Clone(),
        Cryptography = Cryptography.Clone()
    };
}

/// <summary>
/// Authentication, authorization and security-related
/// behavior for the Resource API.
/// </summary>
public sealed class UAuthResourceAuthOptions
{
    /// <summary>
    /// Gets or sets an explicit authentication mode for this Resource API.
    /// </summary>
    /// <remarks>
    /// When null, the registered authentication mode resolver determines the mode using the ResourceApi application profile.
    /// The built-in resolver selects Hybrid.
    /// The resolved mode is fixed for this Resource API runtime.
    /// </remarks>
    public UAuthMode? Mode { get; set; }

    public UAuthResourceSurrogateTransportOptions SessionId
    {
        get;
        set;
    } = new()
    {
        Mode = SurrogateTransport.Cookie,
        CookieName = UAuthConstants.Cookies.SessionId
    };

    public UAuthResourceSurrogateTransportOptions AccessToken
    {
        get;
        set;
    } = new()
    {
        Mode = SurrogateTransport.Header,
        CookieName = UAuthConstants.Cookies.AccessToken
    };

    public UAuthResourceDeviceOptions Device { get; set; } = new();

    public UAuthJwtValidationOptions? Jwt { get; set; }
    public UAuthResourceValidationOptions Validation { get; set; } = new();

    internal UAuthResourceAuthOptions Clone() => new()
    {
        Mode = Mode,
        SessionId = SessionId.Clone(),
        AccessToken = AccessToken.Clone(),
        Device = Device.Clone(),
        Jwt = Jwt is null
            ? null
            : new UAuthJwtValidationOptions
            {
                Issuer = Jwt.Issuer,
                Audience = Jwt.Audience,
                ValidAlgorithms = Jwt.ValidAlgorithms.ToArray(),
                ClockSkew = Jwt.ClockSkew,
                MaximumTokenSizeInBytes = Jwt.MaximumTokenSizeInBytes
            },
        Validation = Validation.Clone()
    };
}

/// <summary>
/// Device security policies applied during surrogate validation.
/// </summary>
public sealed class UAuthResourceDeviceOptions
{
    public DeviceMismatchBehavior MismatchBehavior { get; set; } = DeviceMismatchBehavior.Reject;

    internal UAuthResourceDeviceOptions Clone() => new()
    {
        MismatchBehavior = MismatchBehavior
    };
}

/// <summary>
/// Configuration for communication with the UltimateAuth Hub.
/// </summary>
public sealed class UAuthResourceHubOptions
{
    /// <summary>Gets or sets the absolute HTTP(S) Hub URL, including any deployment path prefix.</summary>
    public string BaseUrl { get; set; } = string.Empty;

    /// <summary>Gets or sets the Hub's authentication endpoint base path.</summary>
    public string EndpointBasePath { get; set; } = UAuthConstants.Routes.Auth;

    /// <summary>Includes the resolved tenant before the authentication base path.</summary>
    public bool EnableTenantRoute { get; set; }

    /// <summary>Sends the resolved tenant in the configured Hub tenant header.</summary>
    public bool EnableTenantHeader { get; set; }

    /// <summary>Gets or sets the Hub's tenant request header name.</summary>
    public string TenantHeaderName { get; set; } = UAuthConstants.Headers.Tenant;

    /// <summary>Gets or sets the outgoing session ID transport for PureOpaque and Hybrid. Defaults to Cookie.</summary>
    public SurrogateTransport SessionTransport { get; set; } = SurrogateTransport.Cookie;

    /// <summary>Gets or sets the Hub's session cookie name when session IDs are sent by cookie.</summary>
    public string SessionCookieName { get; set; } = UAuthConstants.Cookies.SessionId;

    /// <summary>Gets or sets the Hub's request header name when session IDs are sent by header.</summary>
    public string SessionHeaderName { get; set; } = UAuthConstants.Headers.SessionId;

    /// <summary>Gets or sets whether the Hub's session header uses a raw value or the Bearer format.</summary>
    public HeaderValueFormat SessionHeaderFormat { get; set; } = HeaderValueFormat.Bearer;

    /// <summary>Gets or sets the outgoing access token transport for SemiHybrid authoritative validation.</summary>
    /// <remarks>Header transport uses Authorization Bearer. The Hub's response delivery header does not affect this.</remarks>
    public SurrogateTransport AccessTokenTransport { get; set; } = SurrogateTransport.Header;

    /// <summary>Gets or sets the Hub's access token cookie name when access tokens are sent by cookie.</summary>
    public string AccessTokenCookieName { get; set; } = UAuthConstants.Cookies.AccessToken;

    internal UAuthResourceHubOptions Clone() => new()
    {
        BaseUrl = BaseUrl,
        EndpointBasePath = EndpointBasePath,
        EnableTenantRoute = EnableTenantRoute,
        EnableTenantHeader = EnableTenantHeader,
        TenantHeaderName = TenantHeaderName,
        SessionTransport = SessionTransport,
        SessionCookieName = SessionCookieName,
        SessionHeaderName = SessionHeaderName,
        SessionHeaderFormat = SessionHeaderFormat,
        AccessTokenTransport = AccessTokenTransport,
        AccessTokenCookieName = AccessTokenCookieName
    };
}

/// <summary>
/// Resource API CORS configuration.
/// </summary>
public sealed class UAuthResourceCorsOptions
{
    public HashSet<string> AllowedOrigins { get; set; } = new();

    public string PolicyName { get; set; } = "UAuthResource";

    internal UAuthResourceCorsOptions Clone() => new()
    {
        AllowedOrigins = new HashSet<string>(AllowedOrigins, AllowedOrigins.Comparer),
        PolicyName = PolicyName
    };
}

public sealed class UAuthResourceCryptographyOptions
{
    public List<UAuthJwtVerificationKeyOptions> JwtVerificationKeys { get; set; } = [];

    internal UAuthResourceCryptographyOptions Clone() => new()
    {
        JwtVerificationKeys = JwtVerificationKeys
            .Select(x => new UAuthJwtVerificationKeyOptions
            {
                KeyId = x.KeyId,
                Key = x.Key
            })
            .ToList()
    };
}

public sealed class UAuthJwtVerificationKeyOptions
{
    public string KeyId { get; set; } = string.Empty;

    /// <summary>
    /// Base64-encoded symmetric verification key.
    /// Development and explicitly configured symmetric JWT validation.
    /// </summary>
    public string Key { get; set; } = string.Empty;
}

public sealed class UAuthResourceValidationOptions
{
    public UAuthValidationRequirement Default { get; set; } = UAuthValidationRequirement.Standard;

    internal UAuthResourceValidationOptions Clone() => new()
    {
        Default = Default
    };
}

/// <summary>
/// Configures how a Resource API accepts an incoming surrogate.
/// </summary>
public sealed class UAuthResourceSurrogateTransportOptions
{
    /// <summary>
    /// Gets or sets the accepted transport mechanism.
    /// </summary>
    public SurrogateTransport Mode { get; set; }

    /// <summary>
    /// Gets or sets the request cookie name.
    /// Required when cookie transport is used.
    /// </summary>
    public string CookieName { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the request header name.
    /// Required when header transport is used.
    /// </summary>
    public string HeaderName { get; set; } = "Authorization";

    /// <summary>
    /// Gets or sets the expected request header value format.
    /// </summary>
    public HeaderValueFormat HeaderFormat { get; set; } = HeaderValueFormat.Bearer;

    internal UAuthResourceSurrogateTransportOptions Clone()
        => new()
        {
            Mode = Mode,
            CookieName = CookieName,
            HeaderName = HeaderName,
            HeaderFormat = HeaderFormat
        };
}
