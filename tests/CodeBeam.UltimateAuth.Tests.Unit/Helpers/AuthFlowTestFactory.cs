using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Infrastructure;

namespace CodeBeam.UltimateAuth.Tests.Unit.Helpers;

internal static class AuthFlowTestFactory
{
    public static AuthFlowContext LoginSuccess(
        ReturnUrlInfo? returnUrlInfo = null,
        EffectiveRedirectResponse? redirect = null)
        => CreateLogin(
            isAuthenticated: true,
            returnUrlInfo: returnUrlInfo,
            redirect: redirect);

    public static AuthFlowContext AnonymousLogin(TenantKey? tenant = null)
        => CreateLogin(isAuthenticated: false, tenant: tenant);

    // Supply userKey when actor identity matters. An authenticated fixture otherwise gets a fresh actor.
    public static AuthFlowContext CreateLogin(
        bool isAuthenticated,
        ReturnUrlInfo? returnUrlInfo = null,
        EffectiveRedirectResponse? redirect = null,
        TenantKey? tenant = null,
        UserKey? userKey = null,
        SessionSecurityContext? session = null,
        EffectiveAuthResponse? response = null,
        UAuthMode mode = UAuthMode.PureOpaque,
        UAuthApplicationProfile applicationProfile = UAuthApplicationProfile.BlazorServer)
    {
        return new AuthFlowContext(
            flowType: AuthFlowType.Login,
            applicationProfile: applicationProfile,
            effectiveMode: mode,
            device: TestDevice.Default(),
            tenantKey: tenant ?? TenantKey.Single,
            isAuthenticated: isAuthenticated,
            userKey: userKey ?? (isAuthenticated ? UserKey.New() : null),
            session: session,
            options: TestServerOptions.Default(),
            response: response ?? new EffectiveAuthResponse(
                sessionIdTransport:
                    EffectiveSurrogateTransport.Disabled(SurrogateKind.SessionId),
                accessTokenTransport:
                    EffectiveSurrogateTransport.Disabled(SurrogateKind.AccessToken),
                refreshTokenTransport:
                    EffectiveSurrogateTransport.Disabled(SurrogateKind.RefreshToken),
                redirect:
                    redirect ?? EffectiveRedirectResponse.Disabled
            ),
            returnUrlInfo: returnUrlInfo ?? ReturnUrlInfo.None()
        );
    }
}
