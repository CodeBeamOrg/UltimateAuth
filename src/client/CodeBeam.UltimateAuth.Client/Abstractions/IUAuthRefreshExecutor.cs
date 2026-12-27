namespace CodeBeam.UltimateAuth.Client.Abstractions;

/// <summary>Executes refresh operations for the refresh coordinator.</summary>
public interface IUAuthRefreshExecutor
{
    /// <summary>Executes a refresh against the specified authentication snapshot.</summary>
    /// <param name="trigger">The reason for refreshing, which determines how the outcome is handled.</param>
    /// <param name="expected">The snapshot to which the refresh applies.</param>
    /// <returns>The outcome of the refresh attempt.</returns>
    Task<RefreshResult> ExecuteAsync(UAuthRefreshTrigger trigger, UAuthTokenSnapshot expected);
}
