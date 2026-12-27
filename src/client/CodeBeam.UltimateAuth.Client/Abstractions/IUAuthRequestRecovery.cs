namespace CodeBeam.UltimateAuth.Client.Abstractions;

/// <summary>Prepares authenticated requests and determines whether a rejected credential can be replaced for replay.</summary>
public interface IUAuthRequestRecovery
{
    /// <summary>Captures the authentication snapshot and performs proactive refresh when enabled and due.</summary>
    /// <param name="ct">A token that cancels the preparation or the caller's wait for refresh.</param>
    /// <returns>The snapshot to use and any refresh failure that prevents sending the request.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    Task<UAuthRequestPreparationResult> PrepareAsync(CancellationToken ct = default);

    /// <summary>Attempts to obtain a replacement access token after the request's token was rejected.</summary>
    /// <param name="rejected">The snapshot used for the rejected request.</param>
    /// <param name="ct">A token that cancels the recovery or the caller's wait for refresh.</param>
    /// <returns>A snapshot with a usable replacement token for the same authentication lifecycle, or <see langword="null"/> when the request cannot be replayed.</returns>
    /// <remarks>The built-in implementation requires reactive refresh to be enabled and the rejected snapshot to contain an access token. It can reuse a token rotated by another request in the same scope.</remarks>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    Task<UAuthTokenSnapshot?> RecoverAsync(UAuthTokenSnapshot rejected, CancellationToken ct = default);
}
