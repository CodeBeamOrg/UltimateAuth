namespace CodeBeam.UltimateAuth.Client;

/// <summary>
/// Orchestrates the lifecycle of UAuthState.
/// This is the single authority responsible for keeping
/// client-side authentication state in sync with the server.
/// </summary>
public interface IUAuthStateManager
{
    /// <summary>
    /// Current in-memory authentication state.
    /// </summary>
    UAuthState State { get; }

    /// <summary>
    /// Ensures the authentication state is valid.
    /// May call server validate/refresh if needed.
    /// </summary>
    /// <param name="force">Whether to request validation even if the current state would otherwise be reused.</param>
    /// <param name="ct">A token that cancels the caller's wait for state validation.</param>
    /// <remarks>The built-in manager can share an in-flight validation within the client scope and may defer validation during rate-limit backoff. Canceling one wait does not cancel the shared validation.</remarks>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    Task EnsureAsync(bool force = false, CancellationToken ct = default);

    /// <summary>
    /// Called after a successful login.
    /// </summary>
    Task OnLoginAsync();

    /// <summary>
    /// Called after logout.
    /// </summary>
    Task OnLogoutAsync();

    /// <summary>
    /// Forces state to be cleared and re-validation required.
    /// </summary>
    void MarkStale();

    /// <summary>
    /// Removes all authentication state information managed by the implementation.
    /// </summary>
    void Clear();
}
