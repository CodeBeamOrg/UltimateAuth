namespace CodeBeam.UltimateAuth.Client.Abstractions;

/// <summary>
/// Represents a storage mechanism for client-side data, allowing for setting, retrieving, removing, and checking the existence of key-value pairs within specified storage scopes.
/// </summary>
public interface IClientStorage
{
    /// <summary>
    /// Sets a value in the specified storage scope with the given key.
    /// </summary>
    /// <param name="scope">The storage scope to write to.</param>
    /// <param name="key">The key under which to store the value.</param>
    /// <param name="value">The value to store.</param>
    ValueTask SetAsync(StorageScope scope, string key, string value);

    /// <summary>
    /// Retrieves a value from the specified storage scope using the given key. Returns null if the key does not exist.
    /// </summary>
    /// <param name="scope">The storage scope to read from.</param>
    /// <param name="key">The key of the value to read.</param>
    /// <returns>The stored value, or <see langword="null"/> when the key is absent.</returns>
    ValueTask<string?> GetAsync(StorageScope scope, string key);

    /// <summary>
    /// Removes a value from the specified storage scope using the given key.
    /// </summary>
    /// <param name="scope">The storage scope to remove the value from.</param>
    /// <param name="key">The key to remove.</param>
    ValueTask RemoveAsync(StorageScope scope, string key);

    /// <summary>
    /// Checks if a value exists in the specified storage scope for the given key.
    /// </summary>
    /// <param name="scope">The storage scope to check.</param>
    /// <param name="key">The key to look for.</param>
    /// <returns><see langword="true"/> when the key is present. Otherwise, <see langword="false"/>.</returns>
    ValueTask<bool> ExistsAsync(StorageScope scope, string key);
}
