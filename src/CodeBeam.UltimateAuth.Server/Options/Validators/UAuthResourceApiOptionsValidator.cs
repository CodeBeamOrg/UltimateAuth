using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.ResourceApi;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace CodeBeam.UltimateAuth.Server.Options;

public sealed class UAuthResourceApiOptionsValidator : IValidateOptions<UAuthResourceApiOptions>
{
    private readonly IEffectiveAuthModeResolver _modeResolver;

    public UAuthResourceApiOptionsValidator(IEffectiveAuthModeResolver modeResolver)
    {
        _modeResolver = modeResolver;
    }

    public ValidateOptionsResult Validate(string? name, UAuthResourceApiOptions options)
    {
        if (options is null)
        {
            return ValidateOptionsResult.Fail("Resource API options cannot be null.");
        }

        var auth = options.Auth;

        if (auth is null)
        {
            return ValidateOptionsResult.Fail("Resource API Auth options cannot be null.");
        }

        var errors = new List<string>();

        UAuthMode mode;

        try
        {
            mode = ResourceApiAuthModeProvider.Resolve(options, _modeResolver);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        {
            return ValidateOptionsResult.Fail(ex.Message);
        }

        if (options.Hub is null)
            errors.Add("Hub must be configured.");

        if (options.Cors is null)
            errors.Add("Cors must be configured.");

        if (options.MultiTenant is null)
            errors.Add("MultiTenant must be configured.");

        if (errors.Count > 0)
            return ValidateOptionsResult.Fail(errors);

        if (auth.SessionId is null)
        {
            errors.Add("Auth.SessionId must be configured.");
        }
        else
        {
            ValidateTransport(auth.SessionId, "Auth.SessionId", errors);
        }

        if (auth.AccessToken is null)
        {
            errors.Add("Auth.AccessToken must be configured.");
        }
        else
        {
            ValidateTransport(auth.AccessToken, "Auth.AccessToken", errors);
        }

        if (auth.Device is null)
            errors.Add("Auth.Device must be configured.");

        if (options.Cryptography is null)
            errors.Add("Cryptography must be configured.");

        if (auth.Device is not null)
        {
            if (!Enum.IsDefined(auth.Device.MismatchBehavior))
                errors.Add("Auth.Device.MismatchBehavior is invalid.");

            if (mode is UAuthMode.PureJwt or UAuthMode.SemiHybrid && auth.Device.MismatchBehavior == DeviceMismatchBehavior.AllowAndRebind)
                errors.Add("JWT authentication modes do not support device rebinding.");
        }

        if (mode is UAuthMode.PureJwt or UAuthMode.SemiHybrid)
        {
            if (auth.Jwt is null)
            {
                errors.Add("Auth.Jwt is required in PureJwt and SemiHybrid modes.");
            }
            else
            {
                if (string.IsNullOrWhiteSpace(auth.Jwt.Issuer))
                    errors.Add("Auth.Jwt.Issuer is required.");

                if (string.IsNullOrWhiteSpace(auth.Jwt.Audience))
                    errors.Add("Auth.Jwt.Audience is required.");

                if (auth.Jwt.ValidAlgorithms is null ||
                    auth.Jwt.ValidAlgorithms.Count == 0 ||
                    auth.Jwt.ValidAlgorithms.Any(string.IsNullOrWhiteSpace))
                {
                    errors.Add("Auth.Jwt.ValidAlgorithms must contain valid algorithms.");
                }

                if (auth.Jwt.ClockSkew < TimeSpan.Zero)
                    errors.Add("Auth.Jwt.ClockSkew cannot be negative.");

                if (auth.Jwt.MaximumTokenSizeInBytes <= 0)
                    errors.Add("Auth.Jwt.MaximumTokenSizeInBytes must be positive.");
            }
        }

        if (mode is UAuthMode.PureOpaque or UAuthMode.Hybrid or UAuthMode.SemiHybrid)
        {
            ValidateHub(options.Hub!, mode, errors);
        }

        if (auth.Validation is null || !Enum.IsDefined(auth.Validation.Default))
        {
            errors.Add("Auth.Validation.Default is invalid.");
        }

        if (mode == UAuthMode.PureJwt && auth.Validation?.Default == UAuthValidationRequirement.HubValidated)
        {
            errors.Add("PureJwt does not support HubValidated.");
        }

        if (string.IsNullOrWhiteSpace(options?.Cors?.PolicyName))
            errors.Add("Cors.PolicyName is required.");

        if (options?.Cors?.AllowedOrigins is null)
            errors.Add("Cors.AllowedOrigins must not be null.");

        return errors.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(errors);
    }

    private static void ValidateHub(UAuthResourceHubOptions hub, UAuthMode mode, List<string> errors)
    {
        if (string.IsNullOrWhiteSpace(hub.BaseUrl))
            errors.Add("Hub.BaseUrl is required for remote session validation.");
        else if (!RemoteHubValidationRequest.IsHubBaseUrl(hub.BaseUrl))
            errors.Add("Hub.BaseUrl must be an absolute HTTP(S) URL.");

        if (!RemoteHubValidationRequest.IsEndpointBasePath(hub.EndpointBasePath))
            errors.Add("Hub.EndpointBasePath must be a literal authentication route path.");

        var isJwt = mode == UAuthMode.SemiHybrid;
        var transport = isJwt ? hub.AccessTokenTransport : hub.SessionTransport;
        var headerName = isJwt ? HeaderNames.Authorization : hub.SessionHeaderName;

        switch (transport)
        {
            case SurrogateTransport.Cookie:
                if (!RemoteHubValidationRequest.IsToken(isJwt ? hub.AccessTokenCookieName : hub.SessionCookieName))
                    errors.Add(isJwt ? "Hub.AccessTokenCookieName is invalid." : "Hub.SessionCookieName is invalid.");
                break;

            case SurrogateTransport.Header:
                if (!isJwt)
                {
                    if (!RemoteHubValidationRequest.IsCustomRequestHeader(headerName))
                        errors.Add("Hub.SessionHeaderName is invalid or reserved.");
                    if (!Enum.IsDefined(hub.SessionHeaderFormat))
                        errors.Add("Hub.SessionHeaderFormat is invalid.");
                }
                break;

            default:
                errors.Add(isJwt ? "Hub.AccessTokenTransport is unsupported." : "Hub.SessionTransport is unsupported.");
                break;
        }

        if (hub.EnableTenantHeader &&
            !RemoteHubValidationRequest.IsTenantHeader(hub.TenantHeaderName, transport == SurrogateTransport.Header ? headerName : null))
        {
            errors.Add("Hub.TenantHeaderName is invalid, reserved or conflicts with the credential header.");
        }
    }

    private static void ValidateTransport(UAuthResourceSurrogateTransportOptions transport, string path, List<string> errors)
    {
        switch (transport.Mode)
        {
            case SurrogateTransport.Cookie:
                if (string.IsNullOrWhiteSpace(transport.CookieName))
                    errors.Add($"{path}.CookieName is required.");

                break;

            case SurrogateTransport.Header:
                if (!Enum.IsDefined(transport.HeaderFormat))
                    errors.Add($"{path}.HeaderFormat is invalid.");

                if (string.IsNullOrWhiteSpace(transport.HeaderName))
                    errors.Add($"{path}.HeaderName is required.");

                break;

            default:
                errors.Add($"{path}.Mode is invalid.");
                break;
        }
    }
}
