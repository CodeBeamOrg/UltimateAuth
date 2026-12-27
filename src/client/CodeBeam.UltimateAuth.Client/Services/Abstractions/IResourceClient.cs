using CodeBeam.UltimateAuth.Core.Contracts;

namespace CodeBeam.UltimateAuth.Client.Services;

/// <summary>
/// Provides authenticated HTTP operations for application resources.
/// </summary>
/// <remarks>The configured resource transport determines credential delivery and authentication recovery. Transport or response deserialization failures can propagate as exceptions.</remarks>
public interface IResourceClient
{
    /// <summary>Retrieves data from a resource endpoint using HTTP GET.</summary>
    /// <typeparam name="T">The type to deserialize a successful response body into.</typeparam>
    /// <param name="endpoint">The resource endpoint to call.</param>
    /// <param name="ct">A token that cancels the request.</param>
    /// <returns>The outcome with the deserialized value on success or available problem details on failure.</returns>
    Task<UAuthResult<T>> GetAsync<T>(string endpoint, CancellationToken ct = default);

    /// <summary>Submits a JSON request to a resource endpoint using HTTP POST.</summary>
    /// <typeparam name="T">The type to deserialize a successful response body into.</typeparam>
    /// <param name="endpoint">The resource endpoint to call.</param>
    /// <param name="request">The object to serialize as the request body, if any.</param>
    /// <param name="ct">A token that cancels the request.</param>
    /// <returns>The outcome with the deserialized value on success or available problem details on failure.</returns>
    Task<UAuthResult<T>> PostAsync<T>(string endpoint, object? request, CancellationToken ct = default);

    /// <summary>Sends a JSON request to a resource endpoint using HTTP PUT.</summary>
    /// <typeparam name="T">The type to deserialize a successful response body into.</typeparam>
    /// <param name="endpoint">The resource endpoint to call.</param>
    /// <param name="request">The object to serialize as the request body, if any.</param>
    /// <param name="ct">A token that cancels the request.</param>
    /// <returns>The outcome with the deserialized value on success or available problem details on failure.</returns>
    Task<UAuthResult<T>> PutAsync<T>(string endpoint, object? request, CancellationToken ct = default);

    /// <summary>Sends a JSON request to a resource endpoint using HTTP PATCH.</summary>
    /// <typeparam name="T">The type to deserialize a successful response body into.</typeparam>
    /// <param name="endpoint">The resource endpoint to call.</param>
    /// <param name="request">The object to serialize as the request body, if any.</param>
    /// <param name="ct">A token that cancels the request.</param>
    /// <returns>The outcome with the deserialized value on success or available problem details on failure.</returns>
    Task<UAuthResult<T>> PatchAsync<T>(string endpoint, object? request, CancellationToken ct = default);

    /// <summary>Sends an HTTP DELETE request to a resource endpoint.</summary>
    /// <param name="endpoint">The resource endpoint to call.</param>
    /// <param name="ct">A token that cancels the request.</param>
    /// <returns>The operation outcome and any available problem details on failure.</returns>
    Task<UAuthResult> DeleteAsync(string endpoint, CancellationToken ct = default);
}
