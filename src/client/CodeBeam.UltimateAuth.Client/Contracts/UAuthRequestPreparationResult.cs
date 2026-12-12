namespace CodeBeam.UltimateAuth.Client;

public sealed record UAuthRequestPreparationResult(UAuthTokenSnapshot Snapshot, RefreshResult? Failure = null)
{
    public bool CanProceed => Failure is null;
}
