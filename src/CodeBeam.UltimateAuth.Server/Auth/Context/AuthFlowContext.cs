using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;

namespace CodeBeam.UltimateAuth.Server.Auth;

public sealed class AuthFlowContext
{

    public AuthFlowType FlowType { get; }
    public UAuthApplicationProfile ApplicationProfile { get; }
    public UAuthMode EffectiveMode { get; }
    public DeviceContext Device { get; }

    public TenantKey Tenant { get; }
    public SessionSecurityContext? Session { get; }
    public bool IsAuthenticated { get; }
    public UserKey? UserKey { get; }

    public UAuthServerOptions Options { get; }

    public EffectiveAuthResponse Response { get; }
    public ReturnUrlInfo ReturnUrlInfo { get; }

    public PrimaryTokenKind PrimaryTokenKind { get; }

    // Helpers
    public bool AllowsTokenIssuance =>
        Response.AccessTokenDelivery.Mode != GrantDeliveryMode.None ||
        Response.RefreshTokenDelivery.Mode != GrantDeliveryMode.None;

    public bool IsSingleTenant => Tenant.IsSingle;
    public bool IsMultiTenant => Tenant.IsNormal;

    internal AuthFlowContext(
        AuthFlowType flowType,
        UAuthApplicationProfile applicationProfile,
        UAuthMode effectiveMode,
        DeviceContext device,
        TenantKey tenantKey,
        bool isAuthenticated,
        UserKey? userKey,
        SessionSecurityContext? session,
        UAuthServerOptions options,
        EffectiveAuthResponse response,
        PrimaryTokenKind primaryTokenKind,
        ReturnUrlInfo returnUrlInfo)
    {
        if (!tenantKey.IsValid || tenantKey.IsUnresolved)
            throw new InvalidOperationException("AuthFlowContext cannot be created with invalid or unresolved tenant.");

        FlowType = flowType;
        ApplicationProfile = applicationProfile;
        EffectiveMode = effectiveMode;
        Device = device;

        Tenant = tenantKey;
        Session = session;
        IsAuthenticated = isAuthenticated;
        UserKey = userKey;

        Options = options;

        Response = response;
        PrimaryTokenKind = primaryTokenKind;

        ReturnUrlInfo = returnUrlInfo;
    }
}
