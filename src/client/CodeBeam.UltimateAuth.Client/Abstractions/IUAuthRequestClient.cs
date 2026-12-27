namespace CodeBeam.UltimateAuth.Client.Abstractions;

/// <summary>
/// Defines a client for sending requests to the UltimateAuth server, handling navigation, form submissions, JSON payloads, and transactional operations.
/// </summary>
public interface IUAuthRequestClient
{
    /// <summary>
    /// Navigates to the specified endpoint, optionally submitting form data, and handles the response.
    /// </summary>
    /// <param name="endpoint">The UltimateAuth endpoint to navigate to.</param>
    /// <param name="form">The fields to submit during navigation, if any.</param>
    /// <param name="ct">A token that cancels preparation for the navigation.</param>
    /// <returns></returns>
    /// <remarks>In the browser transport, completion indicates that navigation was initiated. The response belongs to the navigated page.</remarks>
    Task NavigateAsync(string endpoint, IDictionary<string, string>? form = null, CancellationToken ct = default);


    /// <summary>
    /// Sends a form submission to the specified endpoint and returns the result of the operation.
    /// </summary>
    /// <param name="endpoint">The UltimateAuth endpoint to call.</param>
    /// <param name="form">The fields to submit, if any.</param>
    /// <param name="ct">A token that cancels the transport operation.</param>
    /// <returns>The endpoint's transport result.</returns>
    Task<UAuthTransportResult> SendFormAsync(string endpoint, IDictionary<string, string>? form = null, CancellationToken ct = default);


    /// <summary>Observes logout before following successful browser redirects. Existing adapters may delegate to their form transport.</summary>
    /// <param name="endpoint">The UltimateAuth endpoint to call.</param>
    /// <param name="form">The fields to submit, if any.</param>
    /// <param name="navigateOnSuccess">Whether to follow a redirect after a successful response.</param>
    /// <param name="ct">A token that cancels the transport operation.</param>
    /// <returns>The endpoint's transport result.</returns>
    Task<UAuthTransportResult> SendFormAsync(string endpoint, IDictionary<string, string>? form, bool navigateOnSuccess, CancellationToken ct = default)
        => SendFormAsync(endpoint, form, ct);

    /// <summary>Submits form data with an explicitly supplied access token.</summary>
    /// <param name="endpoint">The UltimateAuth endpoint to call.</param>
    /// <param name="form">The fields to submit, if any.</param>
    /// <param name="accessToken">The access token to send, or <see langword="null"/> to omit it.</param>
    /// <param name="ct">A token that cancels the transport operation.</param>
    /// <returns>The endpoint's transport result.</returns>
    Task<UAuthTransportResult> SendFormAsync(string endpoint, IDictionary<string, string>? form, string? accessToken, CancellationToken ct = default);

    /// <summary>
    /// Sends a JSON payload to the specified endpoint and returns the result of the operation.
    /// </summary>
    /// <param name="endpoint">The UltimateAuth endpoint to call.</param>
    /// <param name="payload">The object to serialize as the request body, if any.</param>
    /// <param name="ct">A token that cancels the transport operation.</param>
    /// <returns>The endpoint's transport result.</returns>
    Task<UAuthTransportResult> SendJsonAsync(string endpoint, object? payload = null, CancellationToken ct = default);


    /// <summary>Sends a JSON request with the specified authentication handling.</summary>
    /// <param name="endpoint">The UltimateAuth endpoint to call.</param>
    /// <param name="payload">The object to serialize as the request body, if any.</param>
    /// <param name="authentication">How the transport should apply authentication and recovery to this request.</param>
    /// <param name="ct">A token that cancels the transport operation.</param>
    /// <returns>The endpoint's transport result.</returns>
    /// <remarks>The default implementation delegates to the overload without an explicit authentication setting.</remarks>
    Task<UAuthTransportResult> SendJsonAsync(string endpoint, object? payload, UAuthRequestAuthentication authentication, CancellationToken ct = default)
        => SendJsonAsync(endpoint, payload, ct);

    /// <summary>
    /// Attempts to perform a transactional operation by first trying the specified endpoint and, if successful, committing the operation to another endpoint. Returns the result of the try operation.
    /// </summary>
    /// <typeparam name="TTryResult">The type used to deserialize the try response.</typeparam>
    /// <param name="tryEndpoint">The endpoint that previews the operation.</param>
    /// <param name="commitEndpoint">The endpoint that commits an eligible preview.</param>
    /// <param name="request">The input for the operation.</param>
    /// <param name="ct">A token that cancels the caller's transport operation.</param>
    /// <returns>The deserialized try response.</returns>
    Task<TTryResult> TryAndCommitAsync<TTryResult>(string tryEndpoint, string commitEndpoint, object request, CancellationToken ct = default);

    /// <summary>Queries the server for the effective login transport.</summary>
    /// <param name="endpoint">The endpoint that provides login transport metadata.</param>
    /// <param name="ct">A token that cancels the transport operation.</param>
    /// <returns>The supported login transport and access token delivery information.</returns>
    /// <exception cref="CodeBeam.UltimateAuth.Client.Errors.UAuthProtocolException">The Blazor transport receives no usable login transport metadata.</exception>
    Task<UAuthLoginTransportInfo> GetLoginTransportAsync(string endpoint, CancellationToken ct = default);

    /// <summary>Navigates to the application's post-login destination.</summary>
    /// <param name="url">The destination URL on the application origin.</param>
    /// <param name="ct">A token checked before navigation.</param>
    /// <exception cref="ArgumentException"><paramref name="url"/> is empty or whitespace.</exception>
    /// <exception cref="CodeBeam.UltimateAuth.Client.Errors.UAuthProtocolException">The Blazor transport rejects an invalid or cross-origin login destination.</exception>
    Task NavigateToUrlAsync(string url, CancellationToken ct = default);

    /// <summary>Navigates to the verified return URL for a PKCE flow.</summary>
    /// <param name="redirectUrl">The redirect URL returned by the login endpoint.</param>
    /// <param name="expectedReturnUrl">The absolute return URL associated with the current flow.</param>
    /// <param name="ct">A token checked before navigation.</param>
    /// <exception cref="CodeBeam.UltimateAuth.Client.Errors.UAuthProtocolException">The Blazor transport rejects a redirect that is invalid or differs from the expected destination.</exception>
    Task NavigateToPkceReturnUrlAsync(string redirectUrl, string expectedReturnUrl, CancellationToken ct = default);
}
