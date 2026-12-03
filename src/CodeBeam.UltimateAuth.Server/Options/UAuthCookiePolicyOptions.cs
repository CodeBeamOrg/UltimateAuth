using CodeBeam.UltimateAuth.Core.Defaults;

namespace CodeBeam.UltimateAuth.Server.Options;

public sealed class UAuthCookiePolicyOptions
{
    public UAuthCookieOptions Session { get; init; } = new()
    {
        Name = UAuthConstants.Cookies.SessionId,
        HttpOnly = true,
    };

    public UAuthCookieOptions RefreshToken { get; init; } = new()
    {
        Name = UAuthConstants.Cookies.RefreshToken,
        HttpOnly = true,
    };

    public UAuthCookieOptions AccessToken { get; init; } = new()
    {
        Name = UAuthConstants.Cookies.AccessToken,
        HttpOnly = true,
    };

    internal UAuthCookiePolicyOptions Clone() => new()
    {
        Session = Session.Clone(),
        RefreshToken = RefreshToken.Clone(),
        AccessToken = AccessToken.Clone()
    };
}
