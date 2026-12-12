namespace CodeBeam.UltimateAuth.Server.Infrastructure;

/// <summary>
/// Public, deterministic keys for local development only.
/// Never use these values in production.
/// </summary>
public static class UAuthCryptographyConstants
{
    public static readonly string DevelopmentJwtSigningKey =
        Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("UltimateAuth-Development-Only-JWT-Signing-Key-Not-For-Production"));

    public static readonly string DevelopmentTokenHashingKey =
        Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("UltimateAuth-Development-Only-Token-Hashing-Key-Not-For-Production"));

    public const string DefaultJwtKeyId = "uauth-hs256-v1";
}
