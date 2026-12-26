namespace CodeBeam.UltimateAuth.Client;

/// <summary>
/// Indicates that the decorated class is a login page component for the UltimateAuth client.
/// </summary>
[AttributeUsage(AttributeTargets.Class, AllowMultiple = false)]
public sealed class UAuthLoginPageAttribute : Attribute
{
    /// <summary>Gets the preferred login route, when explicitly provided.</summary>
    public string? PreferredRoute { get; }

    /// <summary>Marks a component as a login page.</summary>
    /// <param name="preferredRoute">The preferred route among the component's declared routes, if provided.</param>
    public UAuthLoginPageAttribute(string? preferredRoute = null)
    {
        PreferredRoute = preferredRoute;
    }
}
