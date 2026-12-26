using Microsoft.AspNetCore.Components;

namespace CodeBeam.UltimateAuth.Client.Blazor;

/// <summary>
/// Base class for Blazor components that participate in
/// the UltimateAuth authentication state lifecycle.
/// </summary>
public abstract class UAuthComponentBase : ComponentBase, IDisposable
{
    private UAuthState? _subscribedState;
    private bool _disposed;

    /// <summary>Gets or sets the authentication state supplied by the enclosing UltimateAuth component.</summary>
    [CascadingParameter]
    protected UAuthState AuthState { get; set; } = default!;

    /// <summary>Gets or sets the Blazor navigation service for the component.</summary>
    [Inject]
    protected NavigationManager Navigation { get; set; } = default!;

    /// <summary>
    /// Automatically re-render when the authentication state changes.
    /// </summary>
    protected virtual bool AutoRefreshOnAuthStateChanged => true;

    /// <summary>
    /// Indicates whether the component has been disposed.
    /// </summary>
    protected bool IsDisposed => _disposed;

    /// <summary>Subscribes to changes in the current cascading authentication state.</summary>
    /// <remarks>Derived components that override this method must call the base implementation to retain state change notifications.</remarks>
    /// <exception cref="InvalidOperationException">The required cascading authentication state is missing.</exception>
    protected override void OnParametersSet()
    {
        base.OnParametersSet();

        if (AuthState is null)
        {
            throw new InvalidOperationException(
                $"{GetType().Name} requires a cascading parameter " +
                $"of type {nameof(UAuthState)}. " +
                "Make sure it is used inside <UAuthApp>.");
        }

        if (ReferenceEquals(_subscribedState, AuthState))
            return;

        Unsubscribe();

        _subscribedState = AuthState;
        _subscribedState.Changed += OnAuthStateChanged;
    }

    private void OnAuthStateChanged(UAuthStateChangeReason reason)
    {
        if (_disposed)
            return;

        _ = DispatchAuthStateChangedAsync(reason);
    }

    private async Task DispatchAuthStateChangedAsync(UAuthStateChangeReason reason)
    {
        try
        {
            await InvokeAsync(async () =>
            {
                if (_disposed)
                    return;

                await HandleAuthStateChangedAsync(reason);

                if (!_disposed && AutoRefreshOnAuthStateChanged)
                    StateHasChanged();
            });
        }
        catch (ObjectDisposedException) when (_disposed)
        {
            // Ignore disposal-related exceptions.
        }
        catch (Exception ex)
        {
            if (!_disposed)
                await DispatchExceptionAsync(ex);
        }
    }

    /// <summary>
    /// Called when the authentication state changes.
    /// Override to perform asynchronous state-dependent work.
    /// </summary>
    /// <param name="reason">The reason reported for the authentication state change.</param>
    /// <remarks>The callback runs on the Blazor renderer dispatcher before the automatic render, when enabled.</remarks>
    protected virtual Task HandleAuthStateChangedAsync(UAuthStateChangeReason reason)
    {
        return Task.CompletedTask;
    }

    private void Unsubscribe()
    {
        if (_subscribedState is null)
            return;

        _subscribedState.Changed -= OnAuthStateChanged;
        _subscribedState = null;
    }

    /// <summary>Unsubscribes from authentication state changes and marks the component as disposed.</summary>
    public virtual void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        Unsubscribe();
    }
}
