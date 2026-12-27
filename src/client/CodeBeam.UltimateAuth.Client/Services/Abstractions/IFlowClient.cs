using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Users.Contracts;

// TODO: Add ReauthAsync
namespace CodeBeam.UltimateAuth.Client.Services;

/// <summary>
/// Provides authentication flow operations such as login, logout, session validation,
/// refresh, and PKCE-based authentication.
/// </summary>
/// <remarks>
/// <para>
/// This client is responsible for managing the full authentication lifecycle.
/// It abstracts different auth modes (e.g., session-based, token-based, PKCE).
/// </para>
///
/// <para>
/// Key capabilities:
/// <list type="bullet">
/// <item><description>Login and logout flows</description></item>
/// <item><description>Session validation and refresh</description></item>
/// <item><description>PKCE-based authentication (for WASM and public clients)</description></item>
/// <item><description>Device and session revocation</description></item>
/// </list>
/// </para>
///
/// <para>
/// Important:
/// <list type="bullet">
/// <item><description>Behavior depends on application profile (e.g., Blazor Server vs WASM).</description></item>
/// <item><description>Login may result in redirects or cookie/token updates.</description></item>
/// <item><description>Refresh behavior differs between PureOpaque and Hybrid modes.</description></item>
/// <item><description>Session state is managed server-side and may expire independently.</description></item>
/// </list>
/// </para>
/// </remarks>
public interface IFlowClient
{
    /// <summary>
    /// Logs in using the effective transport configuration.
    /// When a return URL is supplied, successful fetch logins navigate after the authentication state has been updated.
    /// </summary>
    /// <param name="request">The login identifier and credential to submit.</param>
    /// <param name="returnUrl">An optional destination after successful login.</param>
    /// <param name="transport">The requested login transport, or automatic selection.</param>
    /// <returns>The login outcome for fetch, or the result of submitting the browser navigation.</returns>
    /// <remarks>With browser navigation, status 202 indicates that the browser accepted the submission. The server's authentication outcome is established after navigation.</remarks>
    /// <exception cref="ArgumentNullException"><paramref name="request"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="transport"/> is not a supported enumeration value.</exception>
    /// <exception cref="InvalidOperationException">The client profile disallows direct credential posting, or the effective credential delivery is incompatible with navigation.</exception>
    /// <exception cref="NotSupportedException">The client cannot use the credential delivery advertised by the server.</exception>
    Task<UAuthResult> LoginAsync(LoginRequest request, string? returnUrl = null, UAuthLoginTransport transport = UAuthLoginTransport.Auto);

    /// <summary>
    /// Attempts to log in and returns a structured result instead of throwing. UltimateAuth suggestion as better UX.
    /// </summary>
    /// <remarks>
    /// Redirects only on successful login if mode is TryAndCommit. In TryOnly mode, it returns the result without redirecting.
    /// DirectCommit mode behaves same as LoginAsync.
    /// </remarks>
    /// <param name="request">The login identifier and credential to submit.</param>
    /// <param name="mode">Whether to preview, preview and commit, or commit directly.</param>
    /// <param name="returnUrl">An optional destination after successful login.</param>
    /// <param name="transport">The requested login transport, or automatic selection.</param>
    /// <returns>The structured login attempt result, including any reported validation or authentication failure.</returns>
    /// <exception cref="CodeBeam.UltimateAuth.Client.Errors.UAuthProtocolException">The preview response is missing, malformed, or has an unexpected client error status.</exception>
    /// <exception cref="CodeBeam.UltimateAuth.Client.Errors.UAuthTransportException">The request fails at the transport layer.</exception>
    Task<TryLoginResult> TryLoginAsync(LoginRequest request, UAuthSubmitMode mode, string? returnUrl = null, UAuthLoginTransport transport = UAuthLoginTransport.Auto);

    /// <summary>
    /// Logs out the current user.
    /// </summary>
    /// <param name="navigate">
    /// Whether to navigate to the server-provided logout destination after a successful logout. Defaults to true.
    /// </param>
    /// <remarks>After a successful logout response, the client clears its scoped access token and publishes a logout event.</remarks>
    /// <exception cref="CodeBeam.UltimateAuth.Client.Errors.UAuthTransportException">The logout request fails at the transport layer or returns an unsuccessful status.</exception>
    Task LogoutAsync(bool navigate = true);

    /// <summary>
    /// Refreshes the current session or tokens.
    /// </summary>
    /// <remarks>
    /// Behavior depends on auth mode:
    /// <list type="bullet">
    /// <item><description>PureOpaque: touches session</description></item>
    /// <item><description>Hybrid: rotates tokens</description></item>
    /// </list>
    /// </remarks>
    /// <param name="isAuto">Whether to use background refresh scheduling rules for this attempt.</param>
    /// <returns>The refresh outcome, including any requirement to reauthenticate.</returns>
    Task<RefreshResult> RefreshAsync(bool isAuto = false);

    /// <summary>
    /// Validates the current authentication state.
    /// </summary>
    /// <remarks>
    /// Can be used to check if the current session is still valid. For UI refresh, consider using IUAuthStateManager instead.
    /// </remarks>
    /// <returns>The server's validation result for the current authentication evidence.</returns>
    /// <exception cref="CodeBeam.UltimateAuth.Client.Errors.UAuthTransportException">The validation request fails at the transport layer, is rate limited, or returns an unexpected server status.</exception>
    /// <exception cref="CodeBeam.UltimateAuth.Client.Errors.UAuthProtocolException">The server returns a missing, malformed, or unexpected validation response.</exception>
    Task<AuthValidationResult> ValidateAsync();

    /// <summary>
    /// Starts a PKCE authentication flow and navigates to UAuthHub.
    /// </summary>
    /// <remarks>
    /// Typically used in public clients such as Blazor WASM.
    /// </remarks>
    /// <param name="returnUrl">The application destination to return to after the flow, if specified.</param>
    /// <exception cref="InvalidOperationException">PKCE login is disabled by client configuration.</exception>
    /// <exception cref="CodeBeam.UltimateAuth.Client.Errors.UAuthProtocolException">The authorization request fails or the response does not provide a usable authorization code.</exception>
    Task BeginPkceAsync(string? returnUrl = null);

    /// <summary>
    /// Completes a PKCE login flow.
    /// </summary>
    /// <remarks>
    /// Must be called after <see cref="BeginPkceAsync"/>.
    /// </remarks>
    /// <param name="request">The data to submit to complete the active PKCE login flow.</param>
    /// <exception cref="InvalidOperationException">PKCE login is disabled by client configuration.</exception>
    /// <exception cref="NotSupportedException">The client cannot use the credential delivery advertised by the server.</exception>
    /// <exception cref="CodeBeam.UltimateAuth.Client.Errors.UAuthProtocolException">The PKCE completion endpoint rejects the request or returns an invalid response.</exception>
    Task CompletePkceLoginAsync(PkceCompleteRequest request);

    /// <summary>
    /// Attempts to complete a PKCE login flow.
    /// </summary>
    /// <remarks>
    /// Redirects only on successful PKCE login if mode is TryAndCommit. In TryOnly mode, it returns the result without redirecting.
    /// DirectCommit mode behaves same as CompletePkceLoginAsync.
    /// </remarks>
    /// <param name="request">The data to submit to complete the active PKCE login flow.</param>
    /// <param name="mode">Whether to preview, preview and commit, or commit directly.</param>
    /// <returns>The structured PKCE login attempt result.</returns>
    /// <exception cref="InvalidOperationException">PKCE login is disabled by client configuration.</exception>
    /// <exception cref="CodeBeam.UltimateAuth.Client.Errors.UAuthProtocolException">The PKCE preview response is missing or malformed.</exception>
    Task<TryPkceLoginResult> TryCompletePkceLoginAsync(PkceCompleteRequest request, UAuthSubmitMode mode);

    /// <summary>
    /// Logs out the given device session of current user.
    /// </summary>
    /// <param name="request">The device logout target for the current user.</param>
    /// <returns>The outcome and details of the device revocation.</returns>
    Task<UAuthResult<RevokeResult>> LogoutMyDeviceAsync(LogoutDeviceRequest request);

    /// <summary>
    /// Logs out all other sessions except the current one of current user.
    /// </summary>
    /// <returns>The outcome of logging out the other devices.</returns>
    Task<UAuthResult> LogoutMyOtherDevicesAsync();

    /// <summary>
    /// Logs out all sessions of the current user.
    /// </summary>
    /// <returns>The outcome of logging out all devices for the current user.</returns>
    Task<UAuthResult> LogoutAllMyDevicesAsync();

    /// <summary>
    /// Logs out a specific device session for a user.
    /// </summary>
    /// <param name="userKey">The key of the user whose device should be logged out.</param>
    /// <param name="request">The device logout target.</param>
    /// <returns>The outcome and details of the device revocation.</returns>
    Task<UAuthResult<RevokeResult>> LogoutUserDeviceAsync(UserKey userKey, LogoutDeviceRequest request);

    /// <summary>
    /// Logs out all other sessions for a user. Only given chain remains active.
    /// </summary>
    /// <param name="userKey">The key of the user whose devices should be logged out.</param>
    /// <param name="request">The chain to retain when logging out the other devices.</param>
    /// <returns>The outcome of logging out the user's other devices.</returns>
    Task<UAuthResult> LogoutUserOtherDevicesAsync(UserKey userKey, LogoutOtherDevicesRequest request);

    /// <summary>
    /// Logs out all sessions for a user.
    /// </summary>
    /// <param name="userKey">The key of the user whose devices should all be logged out.</param>
    /// <returns>The outcome of logging out all devices for the specified user.</returns>
    Task<UAuthResult> LogoutAllUserDevicesAsync(UserKey userKey);

    /// <summary>Attempts to recover authentication through the refresh flow.</summary>
    /// <returns>The outcome of the recovery attempt.</returns>
    Task<RefreshResult> RecoverAsync();
}
