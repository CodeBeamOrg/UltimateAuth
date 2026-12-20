---
title: Configure credential recovery delivery
order: 6
group: how-to-guides
---

# Configure credential recovery delivery

Implement `ICredentialResetNotifier` from the Credentials package and register your implementation with `AddScoped<ICredentialResetNotifier, ApplicationCredentialResetNotifier>()`. Register it before the server's default notifier or replace that registration explicitly. Use the notification's tenant and user key to select an appropriate verified delivery destination. Deliver the proof and expiry through that channel and keep the proof out of anonymous responses and logs.

Test with a disposable account and an isolated delivery destination. Initiate a reset from the client. Confirm that known and unknown accounts receive generic acknowledgements, and that only the configured recipient receives the proof. Submit an invalid or expired proof and expect HTTP 400 with `invalid_reset_proof`. Submit a valid proof with a password that violates policy to verify corrective feedback. Complete the reset, verify the new password, and verify the configured effect on prior sessions.

See [Credentials SDK](/docs/client-sdk/credentials), [Authentication Lockout and Recovery](/docs/security/authentication-lockout), and [Production deployment](/docs/how-to-guides/deploy-to-production).
