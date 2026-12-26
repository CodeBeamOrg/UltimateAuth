namespace CodeBeam.UltimateAuth.Client.Abstractions;

/// <summary>Coordinates refresh operations for the current client scope.</summary>
/// <remarks>The built-in coordinator shares compatible in-flight refreshes within its own instance. Canceling one caller's wait does not cancel the shared refresh.</remarks>
public interface IUAuthRefreshCoordinator
{
    /// <summary>Requests a refresh for the current authentication snapshot.</summary>
    /// <param name="trigger">The reason for requesting the refresh.</param>
    /// <param name="ct">A token that cancels this caller's wait.</param>
    /// <returns>The refresh outcome, including whether the operation was skipped.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    Task<RefreshResult> RefreshAsync(UAuthRefreshTrigger trigger, CancellationToken ct = default);
    /// <summary>Requests a refresh only while the expected authentication snapshot remains current.</summary>
    /// <param name="trigger">The reason for requesting the refresh.</param>
    /// <param name="expected">The authentication snapshot that must still be current.</param>
    /// <param name="ct">A token that cancels this caller's wait.</param>
    /// <returns>The refresh outcome, including a skipped outcome if authentication or the token changed.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    /// <exception cref="ArgumentNullException"><paramref name="expected"/> is <see langword="null"/>.</exception>
    Task<RefreshResult> RefreshIfCurrentAsync(UAuthRefreshTrigger trigger, UAuthTokenSnapshot expected, CancellationToken ct = default);
}
