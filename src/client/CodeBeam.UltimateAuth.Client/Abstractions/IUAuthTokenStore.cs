using CodeBeam.UltimateAuth.Core.Contracts;

namespace CodeBeam.UltimateAuth.Client.Abstractions;

/// <summary>
/// Stores the access credential associated with the current client scope.
/// </summary>
/// <remarks>
/// The store does not determine the authentication mode, application profile,
/// grant delivery mechanism, or transport.
/// </remarks>
public interface IUAuthTokenStore
{
    /// <summary>
    /// Returns the currently stored access token, if any.
    /// </summary>
    /// <returns>The current access token, or <see langword="null"/> if none is stored.</returns>
    AccessToken? Read();

    /// <summary>Captures the token and its continuity markers as one snapshot.</summary>
    /// <returns>The current access token, generation, and authentication epoch.</returns>
    UAuthTokenSnapshot Capture();

    /// <summary>
    /// Atomically replaces the current access token.
    /// </summary>
    /// <param name="token">The access token to store for the new authentication lifecycle.</param>
    /// <exception cref="ArgumentNullException"><paramref name="token"/> is <see langword="null"/>.</exception>
    void Replace(AccessToken token);

    /// <summary>
    /// Removes the current access token.
    /// </summary>
    void Clear();

    /// <summary>Conditionally replaces the access token within the same authentication lifecycle.</summary>
    /// <param name="expected">The snapshot whose generation and epoch must still match.</param>
    /// <param name="token">The replacement access token.</param>
    /// <returns><see langword="true"/> if the token was rotated. Otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="token"/> is <see langword="null"/>.</exception>
    bool TryRotate(UAuthTokenSnapshot expected, AccessToken token);

    /// <summary>Conditionally removes the access token.</summary>
    /// <param name="expected">The snapshot whose generation and epoch must still match.</param>
    /// <returns><see langword="true"/> if the conditional clear was applied. Otherwise, <see langword="false"/>.</returns>
    bool TryClear(UAuthTokenSnapshot expected);
}
