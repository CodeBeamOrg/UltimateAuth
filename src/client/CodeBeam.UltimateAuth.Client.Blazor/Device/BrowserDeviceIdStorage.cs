using CodeBeam.UltimateAuth.Client.Abstractions;

namespace CodeBeam.UltimateAuth.Client.Blazor;

/// <summary>
/// Represents a device ID storage implementation that uses browser client storage to persist the device ID.
/// </summary>
public sealed class BrowserDeviceIdStorage : IDeviceIdStorage
{
    private const string Key = "udid";
    private readonly IClientStorage _storage;

    /// <inheritdoc />
    /// <summary>Creates device identifier storage backed by the browser.</summary>
    /// <param name="storage">The client storage used to persist the device identifier in local storage.</param>
    public BrowserDeviceIdStorage(IClientStorage storage)
    {
        _storage = storage;
    }

    /// <summary>
    /// Loads the device ID from the browser client storage.
    /// </summary>
    /// <param name="ct">A cancellation token reserved for the storage contract. The browser adapter does not forward it to interop.</param>
    /// <returns>The stored device identifier, or <see langword="null"/> if it is absent or the storage read is canceled.</returns>
    public async ValueTask<string?> LoadAsync(CancellationToken ct = default)
    {
        try
        {
            if (!await _storage.ExistsAsync(StorageScope.Local, Key))
                return null;

            return await _storage.GetAsync(StorageScope.Local, Key);
        }
        catch (TaskCanceledException)
        {
            return null;
        }
    }

    /// <summary>
    /// Saves the device ID to the browser client storage.
    /// </summary>
    /// <param name="deviceId">The device identifier to persist in browser local storage.</param>
    /// <param name="ct">A cancellation token reserved for the storage contract. The browser adapter does not forward it to interop.</param>
    /// <returns></returns>
    public ValueTask SaveAsync(string deviceId, CancellationToken ct = default)
    {
        return _storage.SetAsync(StorageScope.Local, Key, deviceId);
    }
}
