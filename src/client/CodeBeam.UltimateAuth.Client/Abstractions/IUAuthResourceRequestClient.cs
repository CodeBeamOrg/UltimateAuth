namespace CodeBeam.UltimateAuth.Client.Abstractions;

/// <summary>Defines the transport for requests to application resource APIs.</summary>
public interface IUAuthResourceRequestClient
{
    /// <summary>Sends an HTTP request to a resource endpoint.</summary>
    /// <param name="method">The HTTP method to use.</param>
    /// <param name="endpoint">The resource endpoint to call.</param>
    /// <param name="payload">The request body to serialize as JSON, if any.</param>
    /// <param name="ct">A token that cancels the caller's request operation.</param>
    /// <returns>The response status, body, and relevant transport metadata.</returns>
    /// <remarks>The Blazor transport can replay the request once after an explicit authentication recovery challenge, using a replacement access token for the same authentication lifecycle. Cookie-only requests do not qualify for token-based replay.</remarks>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    Task<UAuthResourceTransportResult> SendAsync(string method, string endpoint, object? payload = null, CancellationToken ct = default);
}
