using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.ResourceApi;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using System.Security.Claims;
using System.Text.Encodings.Web;

namespace CodeBeam.UltimateAuth.Server.Authentication;

internal sealed class UAuthResourceAuthenticationHandler : AuthenticationHandler<UAuthAuthenticationSchemeOptions>
{
    private readonly ISurrogateResolver _surrogateResolver;
    private readonly ISessionValidator _sessionValidator;
    private readonly IDeviceContextFactory _deviceFactory;
    private readonly IServiceProvider _services;
    private readonly ResourceApiAuthModeProvider _modeProvider;
    private readonly UAuthResourceApiOptions _resourceOptions;
    private readonly IClock _clock;

    public UAuthResourceAuthenticationHandler(
        ISurrogateResolver surrogateResolver,
        ISessionValidator sessionValidator,
        IDeviceContextFactory deviceFactory,
        IServiceProvider services,
        ResourceApiAuthModeProvider modeProvider,
        IOptions<UAuthResourceApiOptions> resourceOptions,
        IClock clock,
        IOptionsMonitor<UAuthAuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder)
        : base(options, logger, encoder)
    {
        _surrogateResolver = surrogateResolver;
        _sessionValidator = sessionValidator;
        _deviceFactory = deviceFactory;
        _services = services;
        _modeProvider = modeProvider;
        _resourceOptions = resourceOptions.Value;
        _clock = clock;
    }

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var tenant = Context.GetTenant();
        var mode = _modeProvider.Mode;

        return mode.GetPrimarySurrogateKind() switch
        {
            SurrogateKind.SessionId
                => await AuthenticateSessionAsync(tenant),

            SurrogateKind.AccessToken
                => await AuthenticateJwtAsync(tenant, mode),

            _ => AuthenticateResult.Fail("Unsupported primary surrogate.")
        };
    }

    private async Task<AuthenticateResult> AuthenticateSessionAsync(TenantKey tenant)
    {
        var transport = ResourceSurrogateTransportFactory.CreateSessionId(_resourceOptions.Auth);

        var surrogate = await _surrogateResolver.ResolveAsync(Context, transport);

        if (surrogate is null)
            return AuthenticateResult.NoResult();

        if (surrogate.Kind != SurrogateKind.SessionId)
        {
            return AuthenticateResult.Fail("Resource authentication requires a session surrogate.");
        }

        if (!AuthSessionId.TryCreate(surrogate.Value, out var sessionId))
        {
            return AuthenticateResult.Fail("Invalid session");
        }

        var result = await _sessionValidator.ValidateSessionAsync(
            new SessionValidationContext
            {
                Tenant = tenant,
                SessionId = sessionId,
                Device = _deviceFactory.Create(surrogate.Device),
                Now = _clock.UtcNow
            },
            Context.RequestAborted);

        if (!result.IsValid || result.UserKey is null)
            return AuthenticateResult.NoResult();

        Context.Items[UAuthConstants.HttpItems.SessionValidationResult] = result;

        var claims = new List<Claim>
    {
        new(ClaimTypes.NameIdentifier, result.UserKey.Value)
    };

        foreach (var (type, values) in result.Claims.Claims)
        {
            foreach (var value in values)
                claims.Add(new Claim(type, value));
        }

        var identity = new ClaimsIdentity(claims, Scheme.Name);

        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name));
    }

    private async Task<AuthenticateResult> AuthenticateJwtAsync(TenantKey tenant, UAuthMode mode)
    {
        var transport = ResourceSurrogateTransportFactory.CreateAccessToken(mode, _resourceOptions.Auth);

        var surrogate = await _surrogateResolver.ResolveAsync(Context, transport);

        if (surrogate is null)
            return AuthenticateResult.NoResult();

        if (surrogate.Kind != SurrogateKind.AccessToken)
        {
            return AuthenticateResult.Fail("JWT authentication requires an access token.");
        }

        var validator = _services.GetRequiredService<IUAuthJwtValidator>();

        var validated = await validator.ValidateAsync(surrogate.Value, tenant, Context.RequestAborted);

        if (validated is null)
        {
            return AuthenticateResult.Fail("Invalid JWT access token.");
        }

        var mismatchBehavior = _resourceOptions.Auth.Device.MismatchBehavior;

        DeviceId? requestDeviceId = null;

        if (mismatchBehavior == DeviceMismatchBehavior.Reject)
        {
            var requestDevice = await Context.GetDeviceAsync();

            if (DeviceId.TryCreate(requestDevice.DeviceId.Value, out var parsedDeviceId))
            {
                requestDeviceId = parsedDeviceId;
            }
        }

        if (!UAuthJwtPrincipalFactory.TryCreate(
                validated,
                mode,
                mismatchBehavior,
                requestDeviceId,
                Scheme.Name,
                out var principal) ||
            principal is null)
        {
            return AuthenticateResult.Fail("JWT identity does not satisfy authentication mode.");
        }

        return AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name));
    }
}
