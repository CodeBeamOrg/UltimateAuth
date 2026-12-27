namespace CodeBeam.UltimateAuth.Client.Abstractions;

/// <summary>
/// Sends a refresh request through the raw client transport.
/// This operation must never trigger automatic authentication recovery.
/// </summary>
public interface IUAuthRefreshTransport
{
    /// <summary>Sends a refresh request using the transport's current authentication context.</summary>
    /// <param name="ct">A token that cancels the transport operation.</param>
    /// <returns>The refresh endpoint's transport result.</returns>
    Task<UAuthTransportResult> SendAsync(CancellationToken ct = default);
    /// <summary>Sends a refresh request for the specified authentication snapshot.</summary>
    /// <param name="expected">The authentication snapshot associated with the refresh.</param>
    /// <param name="ct">A token that cancels the transport operation.</param>
    /// <returns>The refresh endpoint's transport result.</returns>
    /// <remarks>The default implementation delegates to the overload that accepts only a cancellation token.</remarks>
    Task<UAuthTransportResult> SendAsync(UAuthTokenSnapshot expected, CancellationToken ct = default)
        => SendAsync(ct);
}
