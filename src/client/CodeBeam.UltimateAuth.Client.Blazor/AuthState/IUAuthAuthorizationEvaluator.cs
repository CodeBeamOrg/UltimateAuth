namespace CodeBeam.UltimateAuth.Client.Blazor;

/// <summary>
/// Evaluates UltimateAuth authorization requirements.
/// Implementations should not manage component lifecycle or rendering.
/// </summary>
public interface IUAuthAuthorizationEvaluator
{
    /// <summary>Evaluates the requirements against the current application authentication state.</summary>
    /// <param name="state">The authentication state to evaluate.</param>
    /// <param name="requirement">The session, role, permission, and policy requirements to apply.</param>
    /// <returns>The authorization outcome used by the Blazor component to select what to render.</returns>
    /// <remarks>Enforce access to protected operations at the trusted server boundary.</remarks>
    /// <exception cref="ArgumentNullException"><paramref name="state"/> or <paramref name="requirement"/> is <see langword="null"/>.</exception>
    Task<UAuthAuthorizationResult> EvaluateAsync(UAuthState state, UAuthAuthorizationRequirement requirement);
}
