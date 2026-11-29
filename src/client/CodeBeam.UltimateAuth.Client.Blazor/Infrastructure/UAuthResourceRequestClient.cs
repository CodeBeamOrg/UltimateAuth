using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Errors;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using Microsoft.Extensions.Options;
using Microsoft.JSInterop;

namespace CodeBeam.UltimateAuth.Client.Blazor.Infrastructure;

internal sealed class UAuthResourceRequestClient : IUAuthResourceRequestClient
{
    private readonly IJSRuntime _js;
    private readonly IUAuthClientBootstrapper _bootstrapper;
    private readonly IUAuthTokenStore _tokenStore;
    private readonly IUAuthRequestRecovery _recovery;
    private readonly UAuthClientOptions _options;

    public UAuthResourceRequestClient(IJSRuntime js, IUAuthClientBootstrapper bootstrapper, IUAuthTokenStore tokenStore, IUAuthRequestRecovery recovery, IOptions<UAuthClientOptions> options)
    {
        _js = js;
        _bootstrapper = bootstrapper;
        _tokenStore = tokenStore;
        _recovery = recovery;
        _options = options.Value;
    }

    public async Task<UAuthResourceTransportResult> SendAsync(string method, string endpoint, object? payload = null, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var preparation = await _recovery.PrepareAsync(ct);

        if (!preparation.CanProceed)
        {
            return FromPreparationFailure(preparation.Failure!);
        }

        var snapshot = preparation.Snapshot;

        var first = await SendRawAsync(method, endpoint, payload, snapshot, ct);

        if (!_options.AutoRefresh.Reactive || !first.CanRecoverAuthentication)
        {
            return first;
        }

        if (_tokenStore.Capture().Epoch != snapshot.Epoch)
        {
            return first;
        }

        var refreshed = await _recovery.RecoverAsync(snapshot, ct);

        if (refreshed is null)
        {
            return first;
        }

        ct.ThrowIfCancellationRequested();

        var current = _tokenStore.Capture();

        if (current.Epoch != snapshot.Epoch ||
            current.Generation != refreshed.Generation ||
            current.Token is null ||
            current.Token.IsExpired(DateTimeOffset.UtcNow))
        {
            return first;
        }

        // Replay exactly once.
        return await SendRawAsync(method, endpoint, payload, refreshed, ct);
    }

    private async Task<UAuthResourceTransportResult> SendRawAsync(string method, string endpoint, object? payload, UAuthTokenSnapshot snapshot, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        await _bootstrapper.EnsureStartedAsync(ct);

        ct.ThrowIfCancellationRequested();

        var current = _tokenStore.Capture();

        if (current.Epoch != snapshot.Epoch)
        {
            return new UAuthResourceTransportResult
            {
                Ok = false,
                Status = 401
            };
        }

        // Use the latest credential within the same authentication lifecycle.
        snapshot = current;

        var requestId = Guid.NewGuid().ToString("N");

        using var registration = ct.Register(() =>
        {
            _ = CancelRequestAsync(requestId);
        });

        var token = snapshot.Token;

        if (token is not null && token.IsExpired(DateTimeOffset.UtcNow))
        {
            token = null;
        }

        var result = await _js.InvokeAsync<UAuthResourceTransportResult>(
            "uauth.resourceRequest",
            ct,
            new
            {
                url = endpoint,
                baseAddress = _options.Resource.BaseAddress,
                method,
                payload,
                applicationProfile = _options.ApplicationProfile.ToString(),
                credentials = _options.Resource.Credentials.ToString(),
                accessToken = token?.Token,
                requestId
            });

        if (result is null)
        {
            throw new UAuthProtocolException("Invalid Resource API transport response.");
        }

        if (result.Status == 0)
        {
            throw new UAuthTransportException("Resource API network error.");
        }

        return result;
    }

    private async Task CancelRequestAsync(string requestId)
    {
        try
        {
            await _js.InvokeVoidAsync("uauth.cancelResourceRequest", requestId);
        }
        catch (JSDisconnectedException)
        {
            // Browser circuit is no longer available.
        }
        catch (JSException)
        {
            // Cancellation is best-effort.
        }
    }

    private static UAuthResourceTransportResult FromPreparationFailure(
    RefreshResult failure)
    {
        return new UAuthResourceTransportResult
        {
            Ok = false,
            Status = failure.Status >= 400
                ? failure.Status
                : 401,

            RetryAfter = failure.RetryAfter is { } retryAfter
                ? Math.Ceiling(retryAfter.TotalSeconds)
                    .ToString(
                        System.Globalization.CultureInfo.InvariantCulture)
                : null
        };
    }
}
