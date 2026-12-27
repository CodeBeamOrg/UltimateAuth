using CodeBeam.UltimateAuth.Credentials.Contracts;

namespace CodeBeam.UltimateAuth.Client;

/// <summary>Checks password input against published password policy rules for client-side feedback.</summary>
public static class UAuthPasswordClientValidator
{
    /// <summary>Checks the supplied password for missing input, excessive input length, and policy violations.</summary>
    /// <param name="password">The password input to check.</param>
    /// <param name="policy">The password policy published by the server.</param>
    /// <returns>The error codes for the detected violations, or an empty list if the input passes the client checks.</returns>
    /// <remarks>The server remains responsible for enforcing the password policy.</remarks>
    /// <exception cref="ArgumentNullException"><paramref name="policy"/> is <see langword="null"/>.</exception>
    public static IReadOnlyList<string> Validate(string? password, UAuthPasswordPolicyInfo policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        var errors = new List<string>();

        if (string.IsNullOrEmpty(password))
        {
            errors.Add(PasswordPolicyErrorCodes.Required);
            return errors;
        }

        if (password.Length > 256)
        {
            errors.Add(PasswordPolicyErrorCodes.InputTooLong);
            return errors;
        }

        if (password.Length < policy.MinLength)
            errors.Add(PasswordPolicyErrorCodes.TooShort);

        if (password.Length > policy.MaxLength)
            errors.Add(PasswordPolicyErrorCodes.TooLong);

        if (policy.RequireLetter &&
            !password.Any(char.IsLetter))
            errors.Add(PasswordPolicyErrorCodes.LetterRequired);

        if (policy.RequireDigit &&
            !password.Any(char.IsDigit))
            errors.Add(PasswordPolicyErrorCodes.DigitRequired);

        if (policy.RequireUppercase &&
            !password.Any(char.IsUpper))
            errors.Add(PasswordPolicyErrorCodes.UppercaseRequired);

        if (policy.RequireLowercase &&
            !password.Any(char.IsLower))
            errors.Add(PasswordPolicyErrorCodes.LowercaseRequired);

        if (policy.RequireSpecialCharacter &&
            !password.Any(c => !char.IsLetterOrDigit(c)))
            errors.Add(PasswordPolicyErrorCodes.SpecialCharacterRequired);

        return errors;
    }
}
