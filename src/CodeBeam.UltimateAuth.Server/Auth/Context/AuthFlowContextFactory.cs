using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Infrastructure;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using System.Security.Claims;

namespace CodeBeam.UltimateAuth.Server.Auth;

internal sealed class AuthFlowContextFactory : IAuthFlowContextFactory
{
    private readonly IApplicationProfileReader _applicationProfileReader;
    private readonly IPrimaryTokenResolver _primaryTokenResolver;
    private readonly IEffectiveServerOptionsProvider _serverOptionsProvider;
    private readonly IAuthResponseResolver _authResponseResolver;
    private readonly IDeviceResolver _deviceResolver;
    private readonly IDeviceContextFactory _deviceContextFactory;
    private readonly ISessionValidator _sessionValidator;
    private readonly ISessionLineageValidator _lineageValidator;
    private readonly IClock _clock;

    public AuthFlowContextFactory(
        IApplicationProfileReader applicationProfileReader,
        IPrimaryTokenResolver primaryTokenResolver,
        IEffectiveServerOptionsProvider serverOptionsProvider,
        IAuthResponseResolver authResponseResolver,
        IDeviceResolver deviceResolver,
        IDeviceContextFactory deviceContextFactory,
        ISessionValidator sessionValidator,
        ISessionLineageValidator lineageValidator,
        IClock clock)
    {
        _applicationProfileReader = applicationProfileReader;
        _primaryTokenResolver = primaryTokenResolver;
        _serverOptionsProvider = serverOptionsProvider;
        _authResponseResolver = authResponseResolver;
        _deviceResolver = deviceResolver;
        _deviceContextFactory = deviceContextFactory;
        _sessionValidator = sessionValidator;
        _lineageValidator = lineageValidator;
        _clock = clock;
    }

    public async ValueTask<AuthFlowContext> CreateAsync(HttpContext ctx, AuthFlowType flowType, CancellationToken ct = default)
    {
        var tenant = ctx.GetTenant();
        var sessionCtx = ctx.GetSessionContext();
        var user = ctx.GetUserContext();

        var applicationProfile = await _applicationProfileReader.ReadAsync(ctx);

        var effective = _serverOptionsProvider.GetEffective(ctx, applicationProfile);
        var options = effective.Options;

        var effectiveMode = effective.Mode;
        var allowedModes = options.AllowedModes;

        if (allowedModes is { Count: > 0 } && !allowedModes.Contains(effectiveMode))
            throw new InvalidOperationException($"Auth mode '{effectiveMode}' is not allowed by server configuration.");

        var primaryTokenKind = _primaryTokenResolver.Resolve(effectiveMode);
        var response = _authResponseResolver.Resolve(effectiveMode, flowType, applicationProfile, effective);
        var deviceInfo = await _deviceResolver.ResolveAsync(ctx);
        var deviceContext = _deviceContextFactory.Create(deviceInfo);
        var returnUrl = await ctx.GetReturnUrlAsync();
        var returnUrlInfo = ReturnUrlParser.Parse(returnUrl);


        SessionSecurityContext? sessionSecurityContext = null;
        bool isAuthenticated;
        UserKey? userKey;

        if (effectiveMode == UAuthMode.PureJwt)
        {
            isAuthenticated = user?.IsAuthenticated == true;
            userKey = isAuthenticated ? user?.UserId : null;
        }
        else if (effectiveMode == UAuthMode.SemiHybrid)
        {
            isAuthenticated = false;
            userKey = null;

            var authentication = await ctx.AuthenticateAsync(UAuthConstants.SchemeDefaults.GlobalScheme);

            if (authentication.Succeeded && authentication.Principal is { } principal)
            {
                var subject = principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;

                var sid = principal.FindFirst("sid")?.Value;

                if (UserKey.TryParse(subject, null, out var jwtUserKey) && AuthSessionId.TryCreate(sid, out var metadataSessionId))
                {
                    var validation = await _lineageValidator.ValidateAsync(
                        new SessionValidationContext
                        {
                            Tenant = tenant,
                            SessionId = metadataSessionId,
                            Device = deviceContext,
                            SessionOptions = options.Session,
                            Now = _clock.UtcNow
                        },
                        SessionCredentialPurpose.MetadataOnly,
                        ct);

                    if (validation.IsValid &&
                        validation.UserKey == jwtUserKey &&
                        validation.Tenant == tenant &&
                        validation.SessionId == metadataSessionId)
                    {
                        sessionSecurityContext = SessionValidationMapper.ToSecurityContext(validation);

                        isAuthenticated = true;
                        userKey = jwtUserKey;
                    }
                }
            }
        }
        else
        {
            isAuthenticated = user?.IsAuthenticated ?? false;
            userKey = user?.UserId;

            if (effectiveMode is UAuthMode.PureOpaque or UAuthMode.Hybrid)
            {
                if (!sessionCtx.IsAnonymous)
                {
                    var validation = await _sessionValidator.ValidateSessionAsync(
                        new SessionValidationContext
                        {
                            Tenant = tenant,
                            SessionId = sessionCtx.SessionId!.Value,
                            Device = deviceContext,
                            SessionOptions = options.Session,
                            Now = _clock.UtcNow
                        },
                        ct);

                    sessionSecurityContext = SessionValidationMapper.ToSecurityContext(validation);

                    isAuthenticated = validation.IsValid;

                    if (!isAuthenticated)
                        userKey = null;
                }
                else
                {
                    isAuthenticated = false;
                    userKey = null;
                }
            }
        }

        if (!tenant.IsValid || tenant.IsUnresolved)
            throw new InvalidOperationException("AuthFlowContext cannot be created with invalid or unresolved tenant.");

        // TODO: Implement invariant checker
        //_invariantChecker.Validate(flowType, effectiveMode, response, effectiveOptions);

        return new AuthFlowContext(
            flowType,
            applicationProfile,
            effectiveMode,
            deviceContext,
            tenant,
            isAuthenticated,
            userKey,
            sessionSecurityContext,
            options,
            response,
            primaryTokenKind,
            returnUrlInfo
        );
    }

    public async ValueTask<AuthFlowContext> RecreateWithApplicationProfileAsync(AuthFlowContext existing, UAuthApplicationProfile overriddenProfile, CancellationToken ct = default)
    {
        var flowType = existing.FlowType;
        var tenant = existing.Tenant;

        var effective = _serverOptionsProvider.GetEffective(tenant, overriddenProfile);
        var options = effective.Options;
        var effectiveMode = effective.Mode;

        var allowedModes = options.AllowedModes;

        if (allowedModes is { Count: > 0 } && !allowedModes.Contains(effectiveMode))
        {
            throw new InvalidOperationException($"Auth mode '{effectiveMode}' is not allowed by server configuration.");
        }

        if (effectiveMode != existing.EffectiveMode && existing.IsAuthenticated)
        {
            throw new InvalidOperationException("An authenticated flow cannot change its authentication mode through a application profile override.");
        }

        var primaryTokenKind = _primaryTokenResolver.Resolve(effectiveMode);
        var response = _authResponseResolver.Resolve(effectiveMode, flowType, overriddenProfile, effective);

        var returnUrlInfo = existing.ReturnUrlInfo;
        var deviceContext = existing.Device;
        var session = existing.Session;

        return new AuthFlowContext(
            flowType,
            overriddenProfile,
            effectiveMode,
            deviceContext,
            tenant,
            existing.IsAuthenticated,
            existing.UserKey,
            session,
            options,
            response,
            primaryTokenKind,
            returnUrlInfo
        );
    }

    public ValueTask<AuthFlowContext> RecreateWithDeviceAsync(AuthFlowContext existing, DeviceContext device, CancellationToken ct = default)
    {
        var flowType = existing.FlowType;
        var tenant = existing.Tenant;

        return ValueTask.FromResult(new AuthFlowContext(
            flowType,
            existing.ApplicationProfile,
            existing.EffectiveMode,
            device,
            tenant,
            existing.IsAuthenticated,
            existing.UserKey,
            existing.Session,
            existing.Options,
            existing.Response,
            existing.PrimaryTokenKind,
            existing.ReturnUrlInfo
        ));
    }
}
