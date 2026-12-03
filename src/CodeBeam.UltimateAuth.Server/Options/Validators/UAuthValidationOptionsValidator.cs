using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Server.Options;

public sealed class UAuthValidationOptionsValidator : IValidateOptions<UAuthServerOptions>
{
    public ValidateOptionsResult Validate(string? name, UAuthServerOptions options)
    {
        var validation = options.Validation;

        if (validation is null)
            return ValidateOptionsResult.Fail("Validation options are required.");

        if (!Enum.IsDefined(validation.Default))
            return ValidateOptionsResult.Fail("Validation.Default is invalid.");

        if (validation.Endpoints is null)
            return ValidateOptionsResult.Fail("Validation.Endpoints cannot be null.");

        foreach (var (endpoint, requirement) in validation.Endpoints)
        {
            if (!Enum.IsDefined(endpoint))
                return ValidateOptionsResult.Fail($"Invalid endpoint: {endpoint}.");

            if (!Enum.IsDefined(requirement))
                return ValidateOptionsResult.Fail($"Invalid validation requirement for {endpoint}.");
        }

        return ValidateOptionsResult.Success;
    }
}
