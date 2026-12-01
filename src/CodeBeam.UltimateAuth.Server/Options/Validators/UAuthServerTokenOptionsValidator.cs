using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Server.Options;

internal sealed class UAuthServerTokenOptionsValidator : IValidateOptions<UAuthServerOptions>
{
    public ValidateOptionsResult Validate(string? name, UAuthServerOptions options)
    {
        var errors = new List<string>();
        var tokens = options.Token;

        if (tokens.SessionIdLifetime <= TimeSpan.Zero)
        {
            errors.Add("Token.SessionIdLifetime must be greater than zero.");
        }

        if (tokens.AccessTokenLifetime <= TimeSpan.Zero)
        {
            errors.Add("Token.AccessTokenLifetime must be greater than zero.");
        }

        if (tokens.RefreshTokenConcurrentRequestWindow < TimeSpan.Zero)
        {
            errors.Add("Token.RefreshTokenConcurrentRequestWindow cannot be negative.");
        }

        if (tokens.IssueRefreshToken)
        {
            if (tokens.RefreshTokenLifetime <= TimeSpan.Zero)
            {
                errors.Add("Token.RefreshTokenLifetime must be greater than zero when refresh tokens are enabled.");
            }

            if (tokens.RefreshTokenLifetime <= tokens.AccessTokenLifetime)
            {
                errors.Add("Token.RefreshTokenLifetime must be greater than Token.AccessTokenLifetime.");
            }
        }

        if (string.IsNullOrWhiteSpace(tokens.Issuer) || tokens.Issuer.Trim().Length < 3)
        {
            errors.Add("Token.Issuer must be at least 3 characters.");
        }

        if (string.IsNullOrWhiteSpace(tokens.Audience) || tokens.Audience.Trim().Length < 3)
        {
            errors.Add("Token.Audience must be at least 3 characters.");
        }

        if (tokens.OpaqueIdBytes is < 24 or > 128)
        {
            errors.Add("Token.OpaqueIdBytes must be between 24 and 128 bytes.");
        }

        return errors.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(errors);
    }
}
