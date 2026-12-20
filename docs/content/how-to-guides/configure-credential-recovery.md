---
title: Configure credential recovery delivery
order: 6
group: how-to-guides
---

# Configure credential recovery delivery

Implement `ICredentialResetNotifier` from the Credentials package and register your implementation with `AddScoped<ICredentialResetNotifier, ApplicationCredentialResetNotifier>()`. Register it before the server's default notifier or replace that registration explicitly. Use the notification's tenant and user key to select an appropriate verified delivery destination. Deliver the proof and expiry through that channel and keep the proof out of anonymous responses and logs.

## Connect an application-owned delivery service

The notifier receives the proof, its format and expiration. Implement the delivery interface below using your existing email or notification infrastructure. Resolve the destination for the supplied tenant and user key within that service. Use only a verified destination owned by that account. Keep proof-bearing messages out of general request logs and telemetry.

```csharp
using CodeBeam.UltimateAuth.Credentials;

public interface IRecoveryDelivery
{
    Task SendAsync(CredentialResetNotification notification, CancellationToken ct);
}

public sealed class ApplicationCredentialResetNotifier(IRecoveryDelivery delivery)
    : ICredentialResetNotifier
{
    public Task NotifyAsync(
        CredentialResetNotification notification,
        CancellationToken ct = default)
        => delivery.SendAsync(notification, ct);
}
```

Register the application implementation of `IRecoveryDelivery` together with the notifier in the server host. Apply template escaping and include the expiration in the message. Use a generic acknowledgment for initiation, a generic error for rejected completion proofs, and actionable password policy feedback only when the server returns it after verifying proof.

## Verify delivery and completion

Test with a disposable account and an isolated delivery destination. Initiate a reset from the client. Confirm that known and unknown accounts receive generic acknowledgements, and that only the configured recipient receives the proof. Submit an invalid or expired proof and expect HTTP 400 with `invalid_reset_proof`. Submit a valid proof with a password that violates policy to verify corrective feedback. Complete the reset, verify the new password, and verify the configured effect on prior sessions.

See [Credentials SDK](/docs/client-sdk/credentials), [Authentication Lockout and Recovery](/docs/security/authentication-lockout), and [Production deployment](/docs/how-to-guides/deploy-to-production).
