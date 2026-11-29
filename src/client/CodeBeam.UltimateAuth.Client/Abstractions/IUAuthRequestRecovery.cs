namespace CodeBeam.UltimateAuth.Client.Abstractions;

public interface IUAuthRequestRecovery
{
    Task<UAuthRequestPreparationResult> PrepareAsync(CancellationToken ct = default);

    Task<UAuthTokenSnapshot?> RecoverAsync(UAuthTokenSnapshot rejected, CancellationToken ct = default);
}
