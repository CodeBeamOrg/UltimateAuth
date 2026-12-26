namespace CodeBeam.UltimateAuth.Client;

/// <summary>
/// Represents a storage mechanism for device identifiers.
/// </summary>
public interface IDeviceIdStorage
{
    /// <summary>
    /// Loads the device identifier asynchronously.
    /// </summary>
    /// <param name="ct">A cancellation token for the storage operation, when supported.</param>
    /// <returns>The stored device identifier, or <see langword="null"/> if it is unavailable.</returns>
    ValueTask<string?> LoadAsync(CancellationToken ct = default);

    /// <summary>
    /// Saves the device identifier asynchronously.
    /// </summary>
    /// <param name="deviceId">The device identifier to persist.</param>
    /// <param name="ct">A cancellation token for the storage operation, when supported.</param>
    /// <returns></returns>
    ValueTask SaveAsync(string deviceId, CancellationToken ct = default);
}
