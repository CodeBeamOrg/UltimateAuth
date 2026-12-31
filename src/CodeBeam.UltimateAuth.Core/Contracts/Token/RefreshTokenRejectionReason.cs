namespace CodeBeam.UltimateAuth.Core.Contracts;

/// <summary>Internal detail for invalid credentials. These reasons do not carry token or owner data.</summary>
internal enum RefreshTokenRejectionReason
{
    Unspecified,
    TenantMismatch,
    SessionMismatch,
    DeviceMismatch,
    Revoked
}
