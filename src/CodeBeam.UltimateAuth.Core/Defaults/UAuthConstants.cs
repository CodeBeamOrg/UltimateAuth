namespace CodeBeam.UltimateAuth.Core.Defaults;

public static class UAuthConstants
{
    public static class SchemeDefaults
    {
        public const string GlobalScheme = "UltimateAuth";
    }

    public static class Access
    {
        public const string Permissions = "permissions";
    }

    public static class Claims
    {
        public const string Tenant = "uauth:tenant";
        public const string Permission = "uauth:permission";
        public const string ActorRole = "uauth:actor_role";
    }

    public static class HttpItems
    {
        public const string SessionContext = "__UAuth.SessionContext";
        public const string SessionValidationResult = "__UAuth.SessionValidationResult";
        public const string TenantContextKey = "__UAuthTenant";
        public const string UserContextKey = "__UAuthUser";
    }

    public static class Form
    {
        public const string ReturnUrl = "__uauth_return_url";
        public const string Device = "__uauth_device";
        public const string ApplicationProfile = "__uauth_application_profile";
        public const string FormCacheKey = "__uauth_form";
        public const string DeviceType = "__uauth_device_type";
    }

    public static class Query
    {
        public const string Payload = "uauth";
        public const string Focus = "uauth_focus";
        public const string ReturnUrl = "uauth_return_url";
        public const string Identifier = "uauth_identifier";
        public const string Hub = "uauth_hub";
    }

    public static class Cookies
    {
        public const string SessionId = "__uauth_sid";
        public const string AccessToken = "__uauth_at";
        public const string RefreshToken = "__uauth_rt";
    }

    public static class Headers
    {
        public const string ApplicationProfile = "X-UAuth-ApplicationProfile";
        public const string Tenant = "X-Tenant";
        public const string DeviceId = "X-UDID";
        public const string Refresh = "X-UAuth-Refresh";
        public const string AuthState = "X-UAuth-AuthState";
        public const string DeviceType = "X-Device-Type";
        public const string AuthRecovery = "X-UAuth-Auth-Recovery";
        public const string Validation = "X-UAuth-Validation";

        public const string SessionId = "uas";
        public const string AccessToken = "uat";
        public const string RefreshToken = "uar";
    }

    public static class Routes
    {
        public const string Auth = "/auth";
        public const string Validate = "/validate";
        public const string LoginRedirect = "/__uauth/login-redirect";
    }
}
