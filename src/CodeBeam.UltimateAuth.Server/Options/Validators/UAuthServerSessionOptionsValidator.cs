using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Server.Options;

internal sealed class UAuthServerSessionOptionsValidator : IValidateOptions<UAuthServerOptions>
{
    public ValidateOptionsResult Validate(string? name, UAuthServerOptions options)
    {
        var errors = new List<string>();
        var session = options.Session;
        var sessionLifetime = options.Token.SessionIdLifetime;

        if (sessionLifetime <= TimeSpan.Zero)
            errors.Add("Token.SessionIdLifetime must be greater than zero.");

        if (session.MaxLifetime.HasValue && session.MaxLifetime <= TimeSpan.Zero)
        {
            errors.Add("Session.MaxLifetime must be greater than zero when specified.");
        }

        if (session.MaxLifetime.HasValue && session.MaxLifetime < sessionLifetime)
        {
            errors.Add("Session.MaxLifetime must be greater than or equal to Token.SessionIdLifetime.");
        }

        if (session.IdleTimeout.HasValue && session.IdleTimeout < TimeSpan.Zero)
        {
            errors.Add("Session.IdleTimeout cannot be negative.");
        }

        if (session.IdleTimeout is { } idle && session.TouchInterval is { } touch && idle > TimeSpan.Zero && touch >= idle)
        {
            errors.Add("Session.TouchInterval must be less than Session.IdleTimeout.");
        }

        if (session.SlidingExpiration && session.TouchInterval is { } touchInterval && touchInterval >= sessionLifetime)
        {
            errors.Add("Session.TouchInterval must be less than Token.SessionIdLifetime when SlidingExpiration is enabled.");
        }

        return errors.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(errors);
    }
}
