---
title: Refresh
order: 3
group: auth-flows
---

# Refresh Flow

Refresh is how an existing authentication context continues without asking the user to authenticate again. In UltimateAuth, it is not synonymous with issuing a new access token: the operation depends on the active authentication mode and on whether the context is represented by a server-side session, refresh token, or both.

A successful refresh preserves the authenticated identity and its continuity. It does **not** prove the user's credentials again, create a new login, or necessarily extend every lifetime associated with the authentication.

> This guide describes server-side refresh execution.
>
> For client-side scheduling, proactive renewal, reactive recovery, background refresh, and concurrent request coordination, see [Automatic Refresh](/docs/client-sdk/automatic-refresh).

## The model: continuity, not a second login

UltimateAuth distinguishes three related operations:

- **Authentication** establishes a new authenticated context after the required proof is accepted.
- **Refresh** attempts to continue an already established context, subject to its current validity and security policies.
- **Reauthentication** establishes trust again when continuation is unavailable or no longer permitted.

This distinction matters for both security and client behavior. A refresh request can fail because a session expired, a refresh token is invalid or consumed, the device context does not match, or the underlying chain is no longer usable. The client should treat an unsuccessful refresh as a need to authenticate again, not as an invitation to retry the same credential indefinitely.

## Mode-dependent strategies

| Mode | Continuation mechanism | Required state |
|---|---|---|
| PureOpaque | Session touch | Valid authoritative session |
| Hybrid | Session-backed refresh-token rotation | Valid session and refresh token |
| SemiHybrid | JWT renewal with authoritative session validation | Valid session-bound refresh token and session lineage |
| PureJwt | Session-independent refresh-token rotation | Valid refresh token and refresh chain |

The authentication mode determines how authentication continuity is maintained.

The application uses the same refresh API regardless of the selected mode.

Refresh-token-based continuation is available when refresh-token issuance is enabled for the effective mode.

### PureJwt: refresh without a session

PureJwt uses a persisted refresh-token chain without requiring an authentication session.

The refresh operation:

1. Validates the refresh token, tenant, and device binding.
2. Verifies that the token is associated with a valid refresh chain and is not session-bound.
3. Resolves the authenticated user's current identity information and claims.
4. Generates replacement access and refresh tokens.
5. Atomically consumes the previous refresh token and persists its replacement.

The new JWT access token can be validated independently by Resource APIs.

### Concurrent requests and replay protection

A consumed refresh token cannot be used for another successful rotation.

The configured concurrent-request window distinguishes likely overlapping refresh requests from later reuse attempts.

Reuse outside that window can revoke the associated refresh chain.

For PureJwt, this revocation does not require a Session or SessionChain record.

Previously issued JWT access tokens are not automatically invalidated by refresh-token rotation or refresh-chain revocation.

## Session touch

A session touch is a controlled update to existing server-side authentication state. It does not issue a replacement credential or create a new session.

```mermaid
flowchart TD
    A[Session ID]
    A --> B[Validate Session, Chain and Device]
    B --> C{Session Still Eligible?}

    C -->|No| D[Reject Refresh]
    C -->|Yes| E{Touch Required?}

    E -->|Yes| F[Update Session Activity]
    E -->|No| G[No State Change]

    F --> H[Continue with Same Session ID]
    G --> H
```

In `PureOpaque`, the refresh flow requires a session ID. The session validator checks the session against the current tenant, device context and session options. The touch service then reloads the session and chain from the store and checks that they are still active and consistent, including the chain's active session, tenant, user and chain identifiers.

Touch behavior is governed by the effective session options:

- `TouchInterval` avoids writing activity state on every request. If the interval has not elapsed, the operation may succeed as **NoOp**.
- `TouchMode` is `IfNeeded` by default; `Force` requests a touch even when the normal interval has not elapsed. It does not bypass session validity or monotonic activity requirements.
- Session activity timestamps are monotonic. A touch with a timestamp older than or equal to the recorded `LastSeenAt` is treated as a successful **NoOp** when the session remains valid. Such a touch does not modify the activity timestamp, touch count, session expiration or persistence versions.
- `Session.SlidingExpiration` allows an eligible touch to extend session expiration using the configured `Token.SessionIdLifetime`.
- An absolute chain expiration remains an upper bound; sliding expiration cannot extend the session beyond it.
- `IdleTimeout` participates in chain-state validation. An idle or otherwise inactive chain cannot be revived merely by touching it.

A successful **NoOp** is not a failed refresh: the existing state was valid, but no persistence update was necessary. Likewise, a touch is not an unconditional promise to extend the session's expiry; that depends on policy and the absolute limit.

## Refresh-token rotation

Rotation replaces a valid refresh token while preserving its association with the existing authentication context.

```mermaid
flowchart TD
    A[Refresh Token]
    A --> B[Validate Token, Tenant and Device]
    B --> C{Refresh Context Valid?}

    C -->|No| D[Reject Refresh]
    C -->|Yes| E{Session-backed?}

    E -->|Yes| F[Validate Required Session State]
    E -->|No| G[Validate Independent Refresh Chain]

    F --> H[Prepare Replacement Credentials]
    G --> H

    H --> I[Atomically Consume and Replace Refresh Token]
    I --> J[Return New Surrogates]
```

The rotation service first rejects modes or configurations that do not permit refresh-token issuance (`PureOpaque` or `IssueRefreshToken = false`). It then validates the presented credential and its context. The replacement refresh token and access token are prepared before the existing token is consumed. Persistence uses the refresh-token store's execution boundary and `TryConsumeAsync`, so competing requests cannot both successfully consume the same old token.

Rotation preserves the validated user, session and chain association; it is **not** a new authentication or a new session. Claims for the replacement access token are obtained through the configured claims provider.

### Reuse and concurrent requests

A consumed refresh token cannot be used again to obtain another replacement. UltimateAuth distinguishes two situations:

- **Likely concurrent request:** if a consumed token has a recorded replacement and the second request falls within `RefreshTokenConcurrentRequestWindow`, the second rotation is rejected without treating it as a confirmed replay.
- **Replay outside that window:** the rotation service revokes the associated refresh-token chain, or tokens associated with the session when a chain identifier is unavailable.

This distinction reduces destructive responses to ordinary client-side concurrency while retaining a response to suspicious reuse. The concurrency window is **not** a grace period in which the old token may be exchanged again: the second request still fails.

The rotation implementation shown here revokes refresh-token state. Do not interpret that as an unconditional guarantee that every related server-side session is also revoked; session invalidation is a separate concern.

## How each mode executes

### PureOpaque: session continuation

`PureOpaque` has no refresh-token rotation step. The endpoint resolves the existing session from the authentication flow context, validates it and performs a conditional touch. It returns `Touched` when state was updated or `NoOp` when the valid session required no update.

No access token or refresh token is issued. The existing session ID remains the credential representing the continued context.

### Hybrid: session and token continuity

`Hybrid` requires **both** a valid session ID and a refresh token. The flow:

1. Validates the session and device context.
2. Validates the refresh token and verifies its association with the expected session, chain, user and tenant.
3. Prepares replacement access and refresh tokens without persisting the replacement refresh token.
4. Acquires the authentication owner fence.
5. Performs the session touch operation according to policy.
6. Acquires the session lineage fence, consumes the previous refresh token and persists its replacement.
7. Returns the existing session ID together with replacement access and refresh tokens.

Session touch and refresh-token rotation participate in the same atomic execution boundary. Invalid refresh credentials and token issuance failures do not trigger a session touch.

When the participating persistence stores share a compatible atomic execution boundary, a subsequent rotation failure also rolls back session touch changes.

This rollback guarantee depends on the persistence implementation. Custom providers and independently committed persistence contexts may not provide cross-store atomicity.

### SemiHybrid: JWT and session continuity

SemiHybrid combines JWT access-token renewal with authoritative session lifecycle management.

The refresh operation:

1. Validates the presented refresh token and its required bindings.
2. Resolves the authenticated user's current identity information and claims.
3. Prepares replacement access and refresh tokens without persisting the replacement refresh token.
4. Acquires the authentication owner fence.
5. Validates the authoritative session lineage and applies eligible session touch behavior.
6. Acquires the session lineage fence, consumes the previous refresh token and persists its replacement.

The replacement JWT retains its association with the existing session lineage.

A successful refresh does not create a new authentication session.

The session identifier remains metadata and is not delivered as an opaque authentication credential.

An expired access token does not prevent renewal when the refresh token and its associated session lineage remain valid.

However, a revoked, expired, or otherwise invalid session cannot be renewed through refresh.

As in Hybrid, session touch and refresh-token rotation participate in the same atomic execution boundary. Rollback across participating stores depends on the atomicity guarantees of the persistence implementation.

### PureJwt: session-independent token continuity

PureJwt refresh validates the refresh token and its associated refresh chain without resolving an authentication session.

The previous refresh token is consumed and replaced together with a new JWT access token.

No session root, session chain, or authentication session is created as part of this operation.

Previously issued access tokens remain subject to their own expiration and validation requirements.

## Request Resolution and Response Transport

The effective authentication mode determines how authentication continuity is established.

In PureOpaque and Hybrid, the session ID participates in authentication continuation.

In SemiHybrid, the refresh token identifies the associated session lineage, which must be validated authoritatively.

PureJwt uses a session-independent refresh chain.

Refresh tokens are resolved exclusively from their effective transport configuration.

- When cookie transport is active, the configured refresh cookie is used.
- When header transport is active, the configured request header and header format are used.
- When refresh token transport is disabled, no refresh token is resolved.

The default refresh token name is `uar` for both cookie and header transport.

The `X-Refresh-Token` header is not an implicit token source. It is accepted only when explicitly configured.

Missing, malformed, or duplicate refresh tokens are rejected without falling back to another transport.

On success, the endpoint selects the applicable primary surrogate according to the refresh response policy. A replacement refresh token is written separately when permitted by the policy and when one has been issued.

The HTTP endpoint returns **`204 No Content`** on successful refresh and **`401 Unauthorized`** when continuation fails.

Clients obtain newly issued tokens through the effective transport configuration rather than expecting a JSON token payload.

When `Diagnostics.EnableRefreshDetails` is enabled, the endpoint also writes the refresh outcome through its diagnostic response writer.

## Outcomes and client expectations

| Outcome | Meaning | Client interpretation |
| --- | --- | --- |
| `NoOp` | Existing session is valid; no touch was necessary | Continue normally |
| `Touched` | Existing session activity was updated | Continue normally |
| `Rotated` | Refresh token was consumed and replacement surrogates issued | Replace stored surrogates with the new values |
| `ReauthRequired` | The flow could not safely continue | Stop using the failed refresh token and require authentication |

`RefreshFlowResult` also recognizes `Success` as a successful outcome, although the mode-specific branches described above return `NoOp`, `Touched`, `Rotated` or `ReauthRequired`.

The UltimateAuth Client SDK coordinates refresh attempts through a shared single-flight mechanism within the current client scope.

Custom clients should implement appropriate refresh coordination to avoid unnecessary concurrent rotation attempts.

Server-side rotation and replay protection remain necessary across independent client scopes, applications, and devices.

## Security boundaries

Refresh continues existing trust only while the relevant state remains valid:

- **Session and chain checks:** session-based paths validate active state, tenant, user, chain and session relationships.
- **Device context:** session and refresh-token validation receive the current device context; mismatches can prevent continuation.
- **Single-use refresh tokens:** successful rotation consumes the old credential and persists a replacement.
- **Replay response:** suspicious reuse can revoke refresh-token state associated with the chain or session.
- **Expiration:** idle, session, chain and refresh-token validity rules can end continuation. Refresh does not bypass those limits.
- **Issuance policy:** `IssueRefreshToken = false` prevents rotation before the old token is consumed.

These controls complement one another. A refresh token should be treated as a sensitive credential, not as a harmless request to generate another access token.

## Summary

The useful distinction is not simply *stateful versus stateless*. It is **what must remain valid for authentication to continue**:

- `PureOpaque` continues an existing server-side session, with conditional activity updates.
- `Hybrid` requires session validity and successful refresh-token rotation.
- `SemiHybrid` describes JWT renewal with server-managed lifecycle state.
- `PureJwt` rotates refresh tokens through a session-independent refresh chain.

Refresh does not authenticate a user again. It extends the usefulness of an already established authentication context only within the boundaries of the selected mode and configured security policies.

## Next step

Continue to [Logout Flow](./logout-flow).
