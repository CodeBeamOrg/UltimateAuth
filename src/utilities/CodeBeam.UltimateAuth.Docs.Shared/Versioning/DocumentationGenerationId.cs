namespace CodeBeam.UltimateAuth.Docs.Shared;

public static class DocumentationGenerationId
{
    public static string Create()
    {
        return Guid.NewGuid().ToString("N");
    }

    public static bool IsValid(string? value)
    {
        return value is { Length: 32 } && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    }

    public static void Validate(string value)
    {
        if (!IsValid(value))
        {
            throw new ArgumentException("Invalid documentation generation ID.", nameof(value));
        }
    }
}
