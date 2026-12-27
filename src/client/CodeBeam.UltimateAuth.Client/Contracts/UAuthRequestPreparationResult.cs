namespace CodeBeam.UltimateAuth.Client;

/// <summary>Represents the outcome of preparing a request that may require proactive authentication refresh.</summary>
/// <param name="Snapshot">The scoped authentication snapshot after preparation.</param>
/// <param name="Failure">The refresh outcome that prevents the request from proceeding, if any.</param>
public sealed record UAuthRequestPreparationResult(UAuthTokenSnapshot Snapshot, RefreshResult? Failure = null)
{
    /// <summary>Gets whether preparation permits the request to be sent.</summary>
    public bool CanProceed => Failure is null;
}
