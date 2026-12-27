namespace CodeBeam.UltimateAuth.Client.Infrastructure;

/// <summary>
/// Represents a bridge for browser-specific operations in the UltimateAuth client.
/// </summary>
public interface IBrowserUAuthBridge
{
    /// <summary>
    /// Sets the device ID in the browser's local storage or cookies.
    /// </summary>
    /// <param name="deviceId">The device identifier to make available to the browser bridge.</param>
    ValueTask SetDeviceIdAsync(string deviceId);

    /// <summary>Configures the browser bridge to obtain antiforgery tokens for UltimateAuth requests.</summary>
    /// <param name="tokenUrl">The endpoint from which the browser obtains an antiforgery token.</param>
    /// <param name="trustedOrigin">The trusted server origin, when explicitly supplied.</param>
    ValueTask ConfigureAntiforgeryAsync(string tokenUrl, string? trustedOrigin = null);
}
