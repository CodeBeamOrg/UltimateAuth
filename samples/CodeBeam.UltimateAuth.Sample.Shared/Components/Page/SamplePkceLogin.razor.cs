using CodeBeam.UltimateAuth.Client.Blazor;
using CodeBeam.UltimateAuth.Client.Runtime;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Sample.Shared.Components.Dialogs;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.Logging;
using MudBlazor;

namespace CodeBeam.UltimateAuth.Sample.Shared.Components.Page;

public partial class SamplePkceLogin : UAuthPageBase, IAsyncDisposable
{
    private UAuthClientProductInfo? _productInfo;
    private MudTextField<string> _usernameField = default!;

    private readonly SampleLockoutCountdown _lockoutCountdown = new();
    private TimeSpan _remaining;
    private bool _isLocked;
    private double _progressPercent;
    private int? _remainingAttempts = null;

    protected override async Task OnInitializedAsync()
    {
        _productInfo = ClientProductInfoProvider.Get();
    }

    protected override Task OnUAuthPayloadAsync(AuthFlowPayload payload)
    {
        HandleLoginPayload(payload);
        return Task.CompletedTask;
    }

    protected override async Task OnFocusRequestedAsync()
    {
        await _usernameField.FocusAsync();
    }

    private void HandleLoginPayload(AuthFlowPayload payload)
    {
        if (payload.Flow != AuthFlowType.Login)
            return;

        if (payload.Reason == AuthFailureReason.LockedOut && payload.LockoutUntilUtc is { } until)
        {
            StartCountdown(until);
        }

        _remainingAttempts = payload.RemainingAttempts;

        ShowLoginError(payload.Reason, payload.RemainingAttempts);
    }

    private void ShowLoginError(AuthFailureReason? reason, int? remainingAttempts)
    {
        string message = reason switch
        {
            AuthFailureReason.InvalidCredentials when remainingAttempts is > 0
                => $"Invalid username or password. {remainingAttempts} attempt(s) remaining.",

            AuthFailureReason.InvalidCredentials
                => "Invalid username or password.",

            AuthFailureReason.RequiresMfa
                => "Multi-factor authentication required.",

            AuthFailureReason.LockedOut
                => "Your account is locked.",

            _ => "Login failed."
        };

        Snackbar.Add(message, Severity.Error);
    }

    private async Task StartPkceLogin()
    {
        string? returnUrl = null;
        if (!string.IsNullOrEmpty(ReturnUrl))
            returnUrl = Navigation.BaseUri + ReturnUrl.TrimStart('/');

        await UAuthClient.Flows.BeginPkceAsync(returnUrl);
    }

    private async Task ProgrammaticLogin()
    {
        var deviceId = await DeviceIdProvider.GetOrCreateAsync();
        var request = new LoginRequest
        {
            Identifier = "admin",
            Secret = "admin",
        };
        await UAuthClient.Flows.LoginAsync(request, ReturnUrl ?? "/home");
    }

    private async Task HandleLoginResult(IUAuthTryResult result)
    {
        if (!result.IsSuccess)
        {
            if (result.Reason == AuthFailureReason.LockedOut && result.LockoutUntilUtc is { } until)
            {
                StartCountdown(until);
            }

            _remainingAttempts = result.RemainingAttempts;
            ShowLoginError(result.Reason, result.RemainingAttempts);
        }
    }

    [Inject]
    private ILogger<SamplePkceLogin> CountdownLogger { get; set; } = default!;

    private void StartCountdown(DateTimeOffset until)
    {
        if (IsDisposed)
            return;

        _remaining = _lockoutCountdown.Start(until, UpdateCountdown, CountdownLogger);
        _isLocked = _remaining > TimeSpan.Zero;
        _progressPercent = _isLocked ? 100 : 0;
    }

    private void UpdateCountdown(TimeSpan remaining, double progress)
    {
        _remaining = remaining;
        _progressPercent = progress;
        _isLocked = remaining > TimeSpan.Zero;
        if (!_isLocked)
            _remainingAttempts = null;

        StateHasChanged();
    }

    private async Task OpenResetDialog()
    {
        await DialogService.ShowAsync<ResetDialog>("Reset Credentials", GetDialogParameters(), GetDialogOptions());
    }

    private DialogOptions GetDialogOptions()
    {
        return new DialogOptions
        {
            MaxWidth = MaxWidth.Medium,
            FullWidth = true,
            CloseButton = true
        };
    }

    private DialogParameters GetDialogParameters()
    {
        return new DialogParameters
        {
            ["AuthState"] = AuthState
        };
    }

    public override void Dispose()
    {
        base.Dispose();
        _ = _lockoutCountdown.DisposeAsync();
    }

    public ValueTask DisposeAsync()
    {
        base.Dispose();
        return _lockoutCountdown.DisposeAsync();
    }
}
