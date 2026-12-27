using CodeBeam.UltimateAuth.Client.Abstractions;
using Microsoft.JSInterop;

namespace CodeBeam.UltimateAuth.Client.Blazor.Infrastructure;

/// <summary>
/// Represents a client storage implementation that uses the browser's localStorage and sessionStorage via JavaScript interop.
/// </summary>
/// <remarks>Call this adapter when JavaScript interop is available. Browser storage is accessible to scripts on the same origin and should not be used as a vault for authentication secrets.</remarks>
public sealed class BrowserClientStorage : IClientStorage
{
    private readonly IJSRuntime _js;

    /// <summary>
    /// Initializes a new instance of the <see cref="BrowserClientStorage"/> class with the specified JavaScript runtime.
    /// </summary>
    /// <param name="js">The JavaScript runtime used to access browser storage.</param>
    public BrowserClientStorage(IJSRuntime js)
    {
        _js = js;
    }

    /// <summary>
    /// Sets a value in the specified storage scope (localStorage or sessionStorage) with the given key.
    /// </summary>
    /// <param name="scope">The browser storage scope to write to.</param>
    /// <param name="key">The key under which to store the value.</param>
    /// <param name="value">The value to store.</param>
    /// <returns></returns>
    public ValueTask SetAsync(StorageScope scope, string key, string value)
        => _js.InvokeVoidAsync("uauth.storage.set", Scope(scope), key, value);

    /// <summary>
    /// Gets a value from the specified storage scope (localStorage or sessionStorage) with the given key.
    /// </summary>
    /// <param name="scope">The browser storage scope to read from.</param>
    /// <param name="key">The key of the value to read.</param>
    /// <returns>The stored value, or <see langword="null"/> when the key is absent.</returns>
    public ValueTask<string?> GetAsync(StorageScope scope, string key)
        => _js.InvokeAsync<string?>("uauth.storage.get", Scope(scope), key);

    /// <summary>
    /// Removes a value from the specified storage scope (localStorage or sessionStorage) with the given key.
    /// </summary>
    /// <param name="scope">The browser storage scope to remove the value from.</param>
    /// <param name="key">The key to remove.</param>
    /// <returns></returns>
    public ValueTask RemoveAsync(StorageScope scope, string key)
        => _js.InvokeVoidAsync("uauth.storage.remove", Scope(scope), key);
    
    /// <summary>
    /// Checks if a value exists in the specified storage scope (localStorage or sessionStorage) with the given key.
    /// </summary>
    /// <param name="scope">The browser storage scope to check.</param>
    /// <param name="key">The key to look for.</param>
    /// <returns><see langword="true"/> when the key is present. Otherwise, <see langword="false"/>.</returns>
    public ValueTask<bool> ExistsAsync(StorageScope scope, string key)
        => _js.InvokeAsync<bool>("uauth.storage.exists", Scope(scope), key);

    /// <summary>
    /// Gets the string representation of the storage scope for use in JavaScript interop.
    /// </summary>
    /// <param name="scope"></param>
    /// <returns></returns>
    private static string Scope(StorageScope scope)
        => scope == StorageScope.Local ? "local" : "session";
}
