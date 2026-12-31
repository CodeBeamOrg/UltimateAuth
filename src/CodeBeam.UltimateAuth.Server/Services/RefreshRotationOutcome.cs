using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;

namespace CodeBeam.UltimateAuth.Server.Services;

internal enum RefreshRotationDisposition
{
    Unsupported,
    NotFound,
    InvalidCredential,
    Expired,
    IdentityMismatch,
    TenantMismatch,
    BindingRejected,
    InvalidMetadata,
    OwnerUnavailable,
    SecurityVersionMismatch,
    ReplacementUnavailable,
    AuthenticationFenceRejected,
    LineageFenceRejected,
    ConsumptionRejected,
    WithinConcurrencyWindow,
    ReuseDetected,
    Rotated
}

// Completed means the command returned successfully, without a claim of new mutation or outer commit.
internal enum RefreshReplayMitigation
{
    NoTarget,
    SessionLineageCommandCompleted,
    SessionCommandCompleted,
    RefreshFamilyCommandCompleted
}

// The subject is the stored credential owner, never a claim about the presenter.
internal sealed record RefreshReuseObservation(
    TenantKey? Tenant,
    UserKey? SubjectUserKey,
    UAuthMode Mode,
    RefreshReplayMitigation Mitigation);

/// <summary>Internal rotation facts alongside the existing execution result used for transport.</summary>
internal sealed class RefreshRotationOutcome
{
    private RefreshRotationOutcome(
        RefreshTokenRotationExecution execution,
        RefreshRotationDisposition disposition,
        RefreshTokenRejectionReason validationReason = RefreshTokenRejectionReason.Unspecified,
        RefreshReuseObservation? reuse = null)
    {
        Execution = execution;
        Disposition = disposition;
        ValidationReason = validationReason;
        Reuse = reuse;
    }

    public RefreshTokenRotationExecution Execution { get; }
    public RefreshRotationDisposition Disposition { get; }
    public RefreshTokenRejectionReason ValidationReason { get; }
    public RefreshReuseObservation? Reuse { get; }

    public static RefreshRotationOutcome Rejected(
        RefreshRotationDisposition disposition,
        RefreshTokenRejectionReason validationReason = RefreshTokenRejectionReason.Unspecified)
    {
        if (disposition is RefreshRotationDisposition.Rotated or RefreshRotationDisposition.ReuseDetected)
            throw new ArgumentOutOfRangeException(nameof(disposition));

        return new(FailedExecution(), disposition, validationReason);
    }

    public static RefreshRotationOutcome DetectedReuse(RefreshReuseObservation reuse)
        => new(FailedExecution(), RefreshRotationDisposition.ReuseDetected, reuse: reuse);

    public static RefreshRotationOutcome Rotated(RefreshTokenRotationExecution execution)
        => new(execution, RefreshRotationDisposition.Rotated);

    private static RefreshTokenRotationExecution FailedExecution()
        => new() { Result = RefreshTokenRotationResult.Failed() };
}
