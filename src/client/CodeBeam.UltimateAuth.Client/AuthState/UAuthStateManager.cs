using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Errors;
using CodeBeam.UltimateAuth.Client.Events;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Users.Contracts;
using Microsoft.Extensions.Options;
using System.Net;

namespace CodeBeam.UltimateAuth.Client.Authentication;

internal sealed class UAuthStateManager : IUAuthStateManager, IDisposable
{
    private readonly IUAuthClient _client;
    private readonly IUAuthClientEvents _events;
    private readonly IClock _clock;
    private readonly IUAuthTokenStore _tokenStore;
    private readonly IUAuthRequestClient _requestClient;
    private readonly UAuthRefreshSchedule _refreshSchedule;
    private readonly IUAuthRefreshCoordinator _refreshCoordinator;
    private readonly UAuthClientOptions _options;

    private Task? _ensureTask;
    private DateTimeOffset _validationNotBefore;
    private readonly object _ensureLock = new();
    private bool _initialRecoveryCompleted;
    private long? _ensureEpoch;
    private long? _validationThrottleEpoch;

    public UAuthState State { get; } = UAuthState.Anonymous();

    public UAuthStateManager(
        IUAuthClient client,
        IUAuthClientEvents events,
        IClock clock,
        IUAuthTokenStore tokenStore,
        IUAuthRequestClient requestClient,
        UAuthRefreshSchedule refreshSchedule,
        IUAuthRefreshCoordinator refreshCoordinator,
        IOptions<UAuthClientOptions> options)
    {
        _client = client;
        _events = events;
        _clock = clock;
        _tokenStore = tokenStore;
        _requestClient = requestClient;
        _refreshSchedule = refreshSchedule;
        _refreshCoordinator = refreshCoordinator;
        _options = options.Value;

        _events.StateChanged += HandleStateEvent;
    }

    public Task EnsureAsync(bool force = false, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        Task task;
        TaskCompletionSource? start = null;
        UAuthTokenSnapshot? expected = null;

        lock (_ensureLock)
        {
            var snapshot = _tokenStore.Capture();

            if (_validationThrottleEpoch == snapshot.Epoch && _clock.UtcNow < _validationNotBefore)
            {
                return Task.CompletedTask;
            }

            if (_ensureTask is { IsCompleted: false } && _ensureEpoch == snapshot.Epoch)
            {
                return _ensureTask.WaitAsync(ct);
            }

            if (!force && State.IsAuthenticated && !State.IsStale && _refreshSchedule.IsAuthenticated(snapshot))
            {
                return Task.CompletedTask;
            }

            start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            expected = snapshot;
            _ensureTask = start.Task;
            _ensureEpoch = snapshot.Epoch;
            task = start.Task;
        }

        _ = EnsureInternalAsync(expected!, start!);

        return task.WaitAsync(ct);
    }

    private async Task EnsureInternalAsync(UAuthTokenSnapshot expected, TaskCompletionSource completion)
    {
        try
        {
            if (!IsCurrentEpoch(expected))
                return;

            var result = await _client.Flows.ValidateAsync();

            if (!IsCurrentEpoch(expected))
                return;

            if (!_initialRecoveryCompleted)
            {
                if (result.State == SessionState.NotFound)
                {
                    var recovered = await TryRecoverAuthenticationAsync(expected, CancellationToken.None);

                    if (!IsCurrentEpoch(expected))
                        return;

                    if (recovered)
                    {
                        result = await _client.Flows.ValidateAsync();

                        if (!IsCurrentEpoch(expected))
                            return;
                    }
                }

                _initialRecoveryCompleted = true;
            }

            lock (_ensureLock)
            {
                if (!IsCurrentEpoch(expected))
                    return;

                if (!result.IsValid)
                {
                    ClearAuthenticationState(expected);
                    return;
                }

                if (result.Snapshot is null)
                {
                    State.MarkStale();
                    return;
                }

                _refreshSchedule.MarkAuthenticated(expected);

                State.ApplySnapshot(result.Snapshot, _clock.UtcNow);
            }
        }
        catch (UAuthTransportException ex)
            when (ex.StatusCode == HttpStatusCode.TooManyRequests)
        {
            lock (_ensureLock)
            {
                if (IsCurrentEpoch(expected))
                {
                    _validationThrottleEpoch = expected.Epoch;

                    _validationNotBefore = UAuthRateLimit.NotBefore(
                        _clock.UtcNow,
                        ex.RetryAfter);
                }
            }
        }
        catch (Exception ex)
        {
            completion.TrySetException(ex);
        }
        finally
        {
            lock (_ensureLock)
            {
                if (ReferenceEquals(_ensureTask, completion.Task))
                {
                    _ensureTask = null;
                    _ensureEpoch = null;
                }
            }

            completion.TrySetResult();
        }
    }

    private bool IsCurrentEpoch(UAuthTokenSnapshot expected)
    {
        return _tokenStore.Capture().Epoch == expected.Epoch;
    }

    private async Task HandleStateEvent(UAuthStateEventArgs args)
    {
        switch (args.Type)
        {
            case UAuthStateEvent.LoginSucceeded:
                await EnsureAsync(force: true);
                return;

            case UAuthStateEvent.ReauthenticationRequired:
                {
                    if (args is UAuthStateEventArgs<long> reauth)
                    {
                        if (_tokenStore.Capture().Epoch != reauth.Payload)
                            return;

                        // Executor already cleared the token store.
                        _refreshSchedule.MarkUnauthenticated();
                        State.Clear();
                        return;
                    }

                    ClearAuthenticationState();
                    return;
                }
        }

        if (args.RefreshMode == UAuthStateEventHandlingMode.None)
            return;

        switch (args.Type)
        {
            case UAuthStateEvent.SessionRevoked:
            case UAuthStateEvent.CredentialsChanged:
            case UAuthStateEvent.UserDeleted:
            case UAuthStateEvent.LogoutVariant:
                ClearAuthenticationState();
                return;
        }

        switch (args)
        {
            case UAuthStateEventArgs<UpdateProfileRequest> profile:
                State.UpdateProfile(profile.Payload);
                return;

            case UAuthStateEventArgs<ChangeUserStatusSelfRequest> status:
                State.UpdateUserStatus(status.Payload);
                return;
        }

        switch (args.RefreshMode)
        {
            case UAuthStateEventHandlingMode.Validate:
                await EnsureAsync(force: true);
                return;

            case UAuthStateEventHandlingMode.Patch:
                if (args.Type == UAuthStateEvent.ValidationCalled)
                {
                    if (_ensureTask is { IsCompleted: false })
                        return;

                    State.MarkValidated(_clock.UtcNow);
                    return;
                }

                break;
        }

        State.Touch(true);
    }

    public Task OnLoginAsync()
    {
        return EnsureAsync(force: true);
    }

    public Task OnLogoutAsync()
    {
        ClearAuthenticationState();
        return Task.CompletedTask;
    }

    public void MarkStale()
    {
        State.MarkStale();
    }

    public void Clear()
    {
        ClearAuthenticationState();
    }

    public void Dispose()
    {
        _events.StateChanged -= HandleStateEvent;
    }

    public bool NeedsValidation => !State.IsAuthenticated || State.IsStale;

    private async Task<bool> TryRecoverAuthenticationAsync(UAuthTokenSnapshot expected, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        if (!IsCurrentEpoch(expected))
            return false;

        var existingToken = _tokenStore.Read();

        if (existingToken is not null && !existingToken.IsExpired(_clock.UtcNow))
        {
            return false;
        }

        var transportUrl = UAuthUrlBuilder.Build(_options.Endpoints.BasePath, _options.Endpoints.LoginTransport, _options.MultiTenant);

        var transport = await _requestClient.GetLoginTransportAsync(transportUrl, ct);

        if (!IsCurrentEpoch(expected))
            return false;

        if (!transport.Supported || !transport.AccessTokenInHeader)
        {
            return false;
        }

        var refresh = await _refreshCoordinator.RefreshIfCurrentAsync(UAuthRefreshTrigger.Recovery, expected, ct);

        if (!IsCurrentEpoch(expected))
            return false;

        if (refresh.Status == 429)
        {
            throw UAuthRateLimit.Exception(
                refresh.RetryAfter is { } retryAfter
                    ? Math.Ceiling(retryAfter.TotalSeconds).ToString(System.Globalization.CultureInfo.InvariantCulture)
                    : null);
        }

        if (!refresh.IsSuccess && refresh.ErrorCode != "token_changed")
        {
            return false;
        }

        var recoveredToken = _tokenStore.Read();

        return recoveredToken is not null && !recoveredToken.IsExpired(_clock.UtcNow);
    }

    private void ClearAuthenticationState()
    {
        ClearAuthenticationState(_tokenStore.Capture());
    }

    private void ClearAuthenticationState(UAuthTokenSnapshot expected)
    {
        bool cleared;

        lock (_ensureLock)
        {
            cleared = _tokenStore.TryClear(expected);

            if (cleared)
            {
                _refreshSchedule.MarkUnauthenticated(expected.Epoch);
            }
        }

        if (cleared)
        {
            State.Clear();
        }
    }
}
