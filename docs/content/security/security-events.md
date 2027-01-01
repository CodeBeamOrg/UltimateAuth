---
title: Security Events
order: 9
group: security
---

# Security Events

Security Events are server-side observations for application metrics, security logging and lightweight notifications. Authorization, credential validation and persistence follow the existing framework policies. Client authentication state notifications are a separate API. Use an application-owned durable mechanism when delivery or retention must survive failures.

## Subscribe

```csharp
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Server.Extensions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

builder.Services.AddUltimateAuthServer(options =>
{
    options.Events.On<UserLoggedInContext>(_ => Task.CompletedTask);
    options.Events.On<UserLoginFailedContext>(_ => Task.CompletedTask);
    options.Events.On<RefreshTokenReuseDetectedContext>(
        (context, cancellationToken) => Task.CompletedTask);
});

builder.Services.AddUAuthEventHandler<PasswordChangedContext, PasswordObserver>();
builder.Services.AddUAuthEventHandler<SecurityObserver>();

public sealed class PasswordObserver(ILogger<PasswordObserver> logger)
    : IUAuthEventHandler<PasswordChangedContext>
{
    public Task HandleAsync(PasswordChangedContext context, CancellationToken cancellationToken)
    {
        logger.LogInformation("Observed password replacement {EventId}", context.Metadata.EventId);
        return Task.CompletedTask;
    }
}

public sealed class SecurityObserver(ILogger<SecurityObserver> logger) : IUAuthEventHandler
{
    public Task HandleAsync(IAuthEventContext context, CancellationToken cancellationToken)
    {
        logger.LogInformation("Observed {EventType} {EventId}", context.GetType().Name, context.Metadata.EventId);
        return Task.CompletedTask;
    }
}
```

Use generic Options observers for counters or small reactions. Use typed DI handlers for integrations with scoped application services, such as recording the occurrence ID of `AccountDisabledContext` or sending a credential lifecycle notification through an application-owned mechanism. Use a catch-all handler for cross-cutting telemetry. For refresh reuse alerts, use the reported mitigation and treat reuse as a classification rather than proof of compromise. Keep login failure monitoring short and independent of whether the subject is known.

`OnAnyEvent`, `OnUserLoggedIn` and `OnUserLoggedOut` remain available. Configure subscriptions globally before the first server dispatcher resolves, including handlers registered through the two `AddUAuthEventHandler` overloads. The snapshot is immutable. Callbacks assigned in `ConfigureMode` are outside this snapshot. Generic Options registrations require an exact concrete event type. Duplicate typed DI registrations of the same event and handler pair are ignored. A typed and catch-all registration for one implementation are independent subscriptions.

## Catalog

All contexts carry `AuthEventMetadata`, the resolved resource `Tenant`, and `SubjectUserKey`. The subject is the affected account, and login rejection and refresh reuse can have a null subject. The table lists the additional payload properties and the authoritative producer. Failed, unauthorized or abandoned work is silent unless a rejection or anomaly is itself the observation described.

| Context | Fact and producer boundary | Additional payload and repeat behavior |
| --- | --- | --- |
| `UserLoggedInContext` | Completed server issuance in `LoginOrchestrator` after atomic execution. The subject is the authenticated user. | `EffectiveMode`. Each actual issuance can publish. HTTP credential writing and client storage follow separately. |
| `UserLoggedOutContext` | Explicit logout completed in `UAuthFlowService` or the built-in JWT logout service. The subject comes from validated session or refresh proof. | `EffectiveMode`. A qualifying repeated command may be a no-op. Cookie clearing alone is silent. |
| `UserLoginFailedContext` | Final credential rejection in `LoginOrchestrator`, after applicable attempt tracking. | `EffectiveMode`. Unknown subjects are null. A locked request may be rejected again. Previews, transport rejections and issuance failures are silent. |
| `RefreshTokenReuseDetectedContext` | Reuse classified by refresh rotation, after the observed mitigation branch returns. | `EffectiveMode`, `Mitigation`. A repeated classified attempt may qualify. Grace and unrelated rejection paths are silent. |
| `AccountLockedContext` | A version-checked update creates a newly active authentication lock. Current login producer covers password or other applicable credential factors, and a counted preview can qualify. | `Scope`, `CredentialType`, `LockedUntil`. Extensions or repeated requests against an existing lock are silent. |
| `AccountUnlockedContext` | Authorized explicit removal of an active account or factor lock in the lockout service. | `Scope`, `CredentialType`. Expiration, counter-only resets and repeats are silent. |
| `SessionRevokedContext` | First accepted revocation marker of one owned session in the session application service. | An expired record can acquire a marker. Repeats are silent. |
| `SessionChainRevocationCompletedContext` | Authorized single-chain revocation cascade returned in the session application service. | Each successful command can publish, including a no-op. |
| `DeviceSessionRevocationCompletedContext` | Authorized logout of sessions associated with a selected chain returned in the session application service. | Each successful command can publish. The chain can remain reusable and the device can authenticate again. |
| `PasswordChangedContext` | Explicit self or administrative password replacement and configured invalidation returned in the credential application service. | Each completed replacement can publish. The event makes no claim about plaintext equality. |
| `PasswordResetCompletedContext` | Accepted proof-based reset completed in the credential application service, including proof consumption, factor recovery and configured invalidation. | Initiation, invalid or expired proof, and rejected replay are silent. |
| `CredentialAddedContext` | Explicit insert for an existing account in the credential application service. | `CredentialType`. Reference producer supports passwords. Provisioning and replacement are separate paths. |
| `CredentialRemovedContext` | Accepted explicit soft-delete in the credential application service. | `CredentialType`. Repeats, revocation, restore and purge are silent. |
| `AccountCreatedContext` | Account creation and configured provisioning integrations returned in the user application service. | Each successfully created account can publish. |
| `AccountDisabledContext` | Accepted status update into Disabled in the user application service. | A repeated status command is silent. Authentication lockout is separate. |
| `AccountEnabledContext` | Accepted status update from Disabled to Active in the user application service. | A repeated status command is silent. Unlock and other activation paths are separate. |
| `AccountDeletedContext` | Account soft deletion, integrations, and root and refresh invalidation completed in the user application service. | Repeated deletion is silent. |
| `AccountRestoredContext` | Deletion marker removed and restore integrations returned in the user application service. | Does not imply changed status or restored sessions. A rejected restore is silent. |
| `AccountPurgedContext` | Version-checked physical removal and configured cleanup returned in the user application service. | Earlier or repeated rejected purge commands are silent. |

Authentication outcomes use the operation's effective mode. PureOpaque has no refresh reuse. Explicit JWT logout in PureJwt targets a refresh family, while session-backed logout targets lineage where applicable. Session events require stored sessions or chains. Credential and account observations are mode-independent. Bulk and root revocations and nested invalidation or provisioning are outside the management event catalog. Stateless access tokens can remain valid until expiration according to the configured policy.

## Payload and delivery

The public constructors accept a normal or single-tenant resource key. Required subjects must be valid and the optional subject may be null. Scope determines whether credential type is present on a lock observation. Enum arguments are validated. Metadata has a nonempty event ID and normalizes its timestamp to UTC. The occurrence time is captured at the producer's observation boundary. It can differ from the mutation, database commit and HTTP completion times, and provides no distributed ordering.

Contexts exclude passwords, hashes, reset proofs, credentials, cookies, device fingerprints, raw identifiers, unrestricted claims, full records and exception details. Tenant and user keys remain sensitive. Data retained by an application after `AccountPurgedContext` can outlive the account. Define an appropriate retention policy for any sink.

Observers receive the same immutable context and metadata instance, sequentially in this order:

1. Catch-all Options callback `OnAnyEvent`.
2. Matching named login or logout Options callback.
3. Generic Options observers for the exact event type.
4. Typed DI handlers for that event type.
5. Catch-all DI handlers.

Each multicast entry is awaited separately. DI handlers use the live operation scope. Activation failures, invocation failures and canceled observer tasks are isolated. Diagnostic logs omit event payloads and exception details. The observer token is `CancellationToken.None`, independent of request cancellation. There is no execution timeout. Keep handlers short, bounded and account-independent where practical. Awaited handlers can add externally observable latency, particularly for known versus unknown login subjects and successful anonymous reset or account creation.

An observer can invoke another authorized operation. Delivery from that nested operation is suppressed within the active observer flow, while the nested operation still executes normally. Independent requests deliver their own events. Without matching observers, producers skip event-specific allocation, metadata and timestamp reads.

## Execution boundaries

Framework producers dispatch after the relevant accepted operation returns, outside framework-owned retry callbacks and authentication fences. An enclosing application transaction can still roll back after delivery. In split-context deployments a failed later step can leave earlier writes without a normal completion event. Delivery is best-effort and in-process without retries or durable persistence. Command completion does not establish an affected-row count. Custom providers and replacement framework services retain their existing guarantees. Replacement authentication security managers do not provide the built-in lock transition evidence, and custom refresh validators remain responsible for correct proof and tenant binding. A mismatched or invalid observation tenant is suppressed without changing the underlying operation result.

See [v0.3.0 migration](/docs/migration/v0.3.0) for changes from the released API.
