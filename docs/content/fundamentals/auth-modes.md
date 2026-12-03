---
title: Authentication Modes
order: 5
group: fundamentals
---

# Authentication Modes

UltimateAuth introduces four authentication modes: **PureOpaque**, **Hybrid**, **SemiHybrid**, and **PureJwt**.

They use the same authentication flows, application profiles, authorization model, and client abstractions. What changes is **how an authenticated request proves identity, which server-side state must be checked, and when revocation becomes effective**.

There is no universally best mode. Choose the validation and lifecycle guarantees your application needs, then choose how to deliver credentials to each client.

## The four modes at a glance

All four authentication modes provide the same unified developer experience. When using UltimateAuth's shared APIs, choosing a mode does not make authentication easier or harder to implement.

The difference lies in the underlying authentication strategy, not in how you write your application code.

| Mode | Philosophy | Why choose it? |
|---|---|---|
| **PureOpaque** | Minimalist authentication | You want a streamlined authentication model without unnecessary complexity. |
| **Hybrid** | General-purpose default | You want a balanced, comprehensive solution that grows with your application. |
| **SemiHybrid** | Performance tuning | You want fine-grained control over the balance between performance and centralized security. |
| **PureJwt** | Conventional JWT authentication | You prefer session-independent JWT authentication and do not require UltimateAuth's session-based capabilities. |

Not sure which mode to choose? **Start with Hybrid.** You can always change your authentication strategy later without rewriting your UltimateAuth integration.

| | PureOpaque | Hybrid | SemiHybrid | PureJwt |
|---|---|---|---|---|
| Primary authentication for protected requests | Opaque session | Opaque session | JWT access token | JWT access token |
| Server-side Root / Chain / Session | Yes | Yes | Yes, metadata and lifecycle | No |
| Session record is an authentication credential | Yes | Yes | **No** (`sid` is metadata) | No session ID |
| Server-side session validation for ordinary access | Required | Required | **Optional**, per validation requirement | Not applicable |
| JWT validation for ordinary access | No | Not the supported Resource API path | Yes | Yes |
| Refresh token | No | Yes | Yes | Yes |
| Refresh mechanism | Session touch | Stateful refresh rotation | Stateful refresh rotation + lineage check | Stateful refresh rotation |
| Can invalidate a session-backed request promptly | Yes | Yes | Only where `HubValidated` is enforced | No session-based mechanism |
| Already issued JWT survives session logout | Not applicable | JWT is not the primary Resource API authentication path | On `Standard` requests, until expiry | Until expiry |
| Separate Resource API | Remote session validation | Remote session validation | Local JWT or remote Hub validation | Local JWT validation |
| Main cost | Session infrastructure on each authenticated request | Session infrastructure plus token lifecycle | Choosing appropriate validation for each operation | Stale JWT identity until expiration |

**Important:** An opaque session credential is not the same as a JWT containing a session identifier. In SemiHybrid, the JWT's `sid` claim identifies server-side lineage for applicable checks; it must never be accepted as an opaque session credential.

The table describes current framework authentication paths, not benchmark results. Cryptographic validation, session stores, network latency, and infrastructure design all affect real-world performance.

## One decision matters most: when must the server be consulted?

Think about what should happen after a user signs out, an administrator terminates a session, or a device is revoked.

- **Every protected request must observe session termination:** use **PureOpaque** or **Hybrid**. Their supported protected-resource authentication paths validate server-side session state.
- **Most reads can use a JWT, but important operations must observe session termination:** use **SemiHybrid**. Mark important operations `HubValidated` and allow eligible requests to use `Standard`.
- **Protected resource APIs should not depend on a session service:** use **PureJwt**. Use short-lived JWTs, because server-side session revocation is not part of JWT authentication.

A JWT's signature proves that a trusted issuer signed it. It does **not** prove that the user is still active, the session still exists, or permissions have not changed since issuance.

## PureOpaque — one credential, server-authoritative sessions

PureOpaque uses a randomly generated opaque session credential. The server resolves the session and validates its current state before accepting the request.

```text
Client -- opaque session --> Server
                              |
                              v
                     Session / Chain / Root
                              |
                              v
                         Authenticated
```

**Choose PureOpaque when:** you prefer a small credential surface, predictable server-side revocation, and a simple session lifecycle. It is especially convenient for Blazor Server, MVC, Razor Pages, internal tools, and browser applications with secure session cookies.

**What to expect:**

- No separate JWT access token or rotating refresh-token lifecycle.
- Session continuation uses session touch and the configured expiration policies.
- A revoked or expired session is rejected when the server next validates it.
- Each authenticated request depends on the availability and performance of the session-validation infrastructure.

**Practical tip:** If you deploy multiple application instances, configure a shared session store. A fast local process cache is not a substitute for shared authoritative state unless your invalidation design makes that safe.

### PureOpaque is not limited to server-side applications

PureOpaque is often associated with server-rendered applications, but it is equally a valid authentication model for client-side and distributed applications.

Blazor WebAssembly, JavaScript SPAs, .NET MAUI, desktop applications, and separate Resource APIs can all use opaque session credentials when credential delivery and server-side validation are configured appropriately.

A client-side application does not inherently need JWTs. An opaque credential can be transported through a cookie or an HTTP header without exposing identity claims to the client.

The main consideration is whether the protected resource can consult the authentication authority when validating requests.

For many applications, including distributed ones, PureOpaque may be the simplest sufficient authentication mode.

## Hybrid — authoritative sessions with a separate token lifecycle

Hybrid retains the server-side Root / Chain / Session model while supporting separate token issuance and stateful refresh-token rotation.

```text
Client -- opaque session --> Resource API / Server
                                     |
                                     v
                              Session validation
                                     |
                                     v
                              Root / Chain / Session

                  Refresh token --> Refresh rotation
```

**Choose Hybrid when:** you need centrally managed devices and sessions, immediate rejection when authoritative session validation runs, and a separate refresh-token lifecycle. It is a useful general-purpose choice for applications that communicate with a central UAuthHub.

**A common misunderstanding:** Hybrid having JWT-related token capabilities does **not** make its supported Resource API authentication path stateless. The current separate Resource API path authenticates Hybrid through the opaque session credential and session validation. Do not configure the Resource API as PureJwt simply because the issuing system can produce a JWT; mode-specific binding and validation rules differ.

**What to expect:**

- Session validity remains authoritative for the supported request authentication path.
- Refresh-token rotation and session lifetime are distinct controls.
- A separate Resource API using session validation depends on UAuthHub availability.
- More credential and lifecycle concepts must be configured than in PureOpaque.

**Practical tip:** Choose Hybrid for its *authority and lifecycle model*, not as an assumed JWT performance optimization. If local JWT validation is the requirement, evaluate SemiHybrid or PureJwt instead.

## SemiHybrid — JWT access with selective authoritative validation

SemiHybrid uses signed JWT access tokens, **and** maintains Root / Chain / Session records for authentication lifecycle and selected authoritative operations.

Its defining feature is that **JWT validation and authoritative session validation are separate decisions**.

A SemiHybrid JWT includes a `sid` claim, but the session identifier is **metadata**, not a bearer session credential. A valid JWT can establish identity without a session lookup when the operation requires only `Standard` validation.

### Two validation levels

| Requirement | What is checked | What it does not guarantee |
|---|---|---|
| `Standard` | JWT signature, lifetime, issuer/audience, identity, and applicable device policy | Current server-side session or chain state |
| `HubValidated` | JWT validation **plus** authoritative session lineage validation | Automatic reload of every application role, permission, or business policy |

```text
                     SemiHybrid JWT
                           |
                           v
                   Local JWT validation
                           |
                 Required validation?
                    /             \
             Standard          HubValidated
                |                   |
                |            Session / Chain / Root
                |                   |
                +---------+---------+
                          |
                          v
                 Authorization / API
```

**`HubValidated` is a request-time check, not a permanent upgrade to the JWT.** A previous successful Hub validation does not make subsequent `Standard` requests session-aware. UltimateAuth avoids a cross-request authoritative-validation cache by default; same-request reuse is a different optimization.

### What happens after revocation?

Suppose an administrator terminates the session while its JWT is still within its lifetime:

| Next operation | Outcome |
|---|---|
| `Standard` endpoint | The JWT may still authenticate until expiry |
| `HubValidated` endpoint | The revoked or invalid lineage is rejected |
| Refresh | Session lineage is checked; invalid lineage prevents continuation |
| New login | Requires the normal authentication flow and applicable admission policies |

This makes SemiHybrid useful when **the cost of querying session state on every request is unnecessary, but selected operations need current lifecycle authority**.

### Choosing which operations need HubValidated

A sensible starting policy is:

| Operation | Suggested requirement | Why |
|---|---|---|
| Low-risk catalog reads or user-neutral queries | `Standard` | A short-lived JWT is often sufficient |
| Profile display, when eventual consistency is acceptable | `Standard` | Avoids an additional session validation |
| Payment, high-impact changes, or sensitive administrative actions | `HubValidated` | Check that the session lineage remains active |
| Session and device management | `HubValidated` | These operations rely on authoritative session state |
| Login and refresh | Their own authentication proof/flow | Do not treat them as ordinary protected GET requests |

These are **application design recommendations**, not a promise that every listed example has that default classification. UltimateAuth classifies built-in endpoints separately and imposes minimum requirements on specific session-management operations. Custom endpoints require an explicit protection decision.

For an application endpoint, use the supported endpoint extension:

```csharp
app.MapPost("/api/account/sensitive-action", HandleSensitiveAction)
   .RequireUAuthHubValidation();
```

`RequireUAuthHubValidation()` adds both Hub-validation metadata and an ASP.NET Core authorization requirement. Simply placing `[UAuthHubValidated]` on an endpoint is not a replacement for requiring authorization.

For an entire Resource API, you can require Hub validation globally:

```csharp
builder.Services.AddUltimateAuthResourceApi(options =>
{
    options.Auth.Mode = UAuthMode.SemiHybrid;
    options.Auth.Validation.Default = UAuthValidationRequirement.HubValidated;
});
```

That configuration prioritizes authoritative checking over the normal stateless performance advantage. Use it deliberately.

On UltimateAuth Server, `options.Validation.Default` and per-built-in-endpoint entries control the applicable minimum validation requirement. Request metadata and framework-imposed minimums can raise a requirement; they are not intended to let a request weaken it.

### Integrated server versus separate Resource API

The *validation requirement* is the same, but the authority can be reached differently:

- **Integrated server:** `HubValidated` checks session lineage through local server services.
- **Separate Resource API:** `HubValidated` performs a remote validation call to UAuthHub. The Resource API first validates the JWT, and the Hub must explicitly confirm the higher validation level.

The remote request carries the access credential and requests `HubValidated`. A successful ordinary (`Standard`) JWT response is insufficient; the Resource API fails closed if the Hub does not confirm authoritative validation.

In a distributed deployment, a `Standard` endpoint can avoid a Hub round trip. A `HubValidated` endpoint pays that cost and depends on the Hub being available. This is the central SemiHybrid trade-off.

### What SemiHybrid does not do automatically

- It does not make every JWT request immediately revocable.
- It does not transform the JWT `sid` into a session credential.
- It does not guarantee that the JWT's roles or permissions reflect recent account changes.
- It does not replace action-level authorization policies or a fresh-authentication requirement for highly sensitive operations.
- It does not make refresh or logout fully stateless; they still depend on persisted state and proof validation.

**Choose SemiHybrid when:** you own multiple APIs, have meaningful session/device-management requirements, and can deliberately separate operations that tolerate JWT staleness from those requiring current session authority.

**Practical tip:** Keep JWT access-token lifetimes reasonably short even when you use `HubValidated`. The token's lifetime determines the exposure window for endpoints that remain `Standard`.

## PureJwt — locally validated access, no session lineage

PureJwt signs JWT access tokens without creating UltimateAuth Root / Chain / Session records for authentication.

```text
Client -- JWT --> Resource API
                     |
                     v
             Local JWT validation
                     |
                     v
                Authorization

Refresh token --> Persisted refresh chain / rotation
```

**Choose PureJwt when:** independent API validation and minimal request-time dependencies matter more than server-side session management. It is a natural fit for distributed resource services and integrations where short JWT validity windows are acceptable.

PureJwt is **stateless for access-token validation**, but it is not entirely persistence-free when refresh tokens are enabled. The refresh-token chain is stored, rotated, and revocable. A successfully revoked refresh chain prevents further refresh, but it cannot retroactively invalidate an access token that a Resource API validates locally.

A PureJwt access token does not include an UltimateAuth `sid` claim. `HubValidated` is not supported because there is no server-side session lineage to check.

**Practical tips:**

- Prefer short JWT lifetimes and explicit issuer, audience, signing-algorithm, and key validation.
- Treat JWT claims as a snapshot taken at issuance, not a live user directory.
- Use separate application authorization mechanisms when account changes must become effective immediately.
- Do not confuse revoking refresh capability with revoking an already issued access token.

## Selecting a mode for your application

### Not sure which mode to choose? Start with Hybrid.

If you are unsure which authentication mode best fits your application, **Hybrid is the recommended general-purpose starting point.**

It combines server-authoritative session control with a separate token lifecycle, providing a balanced foundation for security, flexibility, and application growth.

Hybrid is also the default authentication mode for most UltimateAuth Application Profiles.

It is suitable for both new and growing applications, including those that may later introduce additional clients, separate Resource APIs, or distributed infrastructure.

You do not need to anticipate every future requirement. If your needs change, you can switch to another authentication mode without rewriting your UltimateAuth integration.

Start with the required security behavior, not the UI framework. These are useful starting points rather than hard restrictions:

| Your priority | Start with | Consider instead when... |
|---|---|---|
| Simple server-rendered app with cookies | **PureOpaque** | You need a separate token lifecycle |
| Client-side or native application with simple, centrally validated authentication | **PureOpaque** | You need independent access and refresh token lifecycles or local JWT validation |
| Internal/admin system requiring session authority on each request | **PureOpaque** or **Hybrid** | Some operations can tolerate a short JWT validity window |
| Central UAuthHub, managed devices, and rotating refresh tokens | **Hybrid** | Separate APIs should authenticate JWTs locally |
| Distributed APIs, but selected operations require session revocation checks | **SemiHybrid** | No server-side session management is needed |
| APIs where most reads should avoid Hub calls | **SemiHybrid** | No operation needs authoritative lineage; then choose PureJwt |
| Standalone JWT resource validation | **PureJwt** | Users need managed session/device lifecycles |
| Strong current session guarantees for sensitive operations | **Hybrid** or **SemiHybrid** with `HubValidated` | Every request must be authoritative; prefer a fully session-backed path |

### Decision examples

**Blazor Server dashboard:** PureOpaque is often simplest. The server already handles interaction state, and a short opaque credential lifecycle is easy to reason about. Long-lived SignalR circuits still need appropriate revalidation.

**Mobile app with device management:** Hybrid works well when server-authoritative sessions are a hard requirement. SemiHybrid is an alternative if the app consumes separate JWT APIs and only selected actions need authoritative checks.

**Public product API with account management:** SemiHybrid can authenticate product reads with `Standard` JWTs and require `HubValidated` for account or high-impact operations. This must be an explicit endpoint protection design, not a reliance on default routing alone.

**Independent service-to-service resource API:** PureJwt is usually simpler if the service only needs locally verifiable access tokens. For immediate authorization changes, add an independent enforcement design rather than assuming JWT revocation.

## Configuration boundaries: do not mix them up

Four different choices are involved:

| Concern | Question it answers |
|---|---|
| **Authentication mode** | What validates identity and which session state exists? |
| **Application Profile** | What type of application is communicating and which defaults are appropriate? |
| **Credential delivery** | Is the credential transported in a cookie or header? |
| **Deployment topology** | Is UAuthHub integrated into the application or hosted separately? |

For example, Blazor WebAssembly does not inherently require Hybrid, and a separate Resource API does not inherently require PureJwt. Those are configurable design choices.

The built-in mode resolver currently selects **PureOpaque for `BlazorServer`** and **Hybrid for other application profiles**. These defaults do not automatically select SemiHybrid for a JWT-enabled application.

To choose a mode explicitly on UltimateAuth Server:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.AuthMode = UAuthMode.SemiHybrid;
});
```

To choose the mode for a separate Resource API:

```csharp
builder.Services.AddUltimateAuthResourceApi(options =>
{
    options.Auth.Mode = UAuthMode.SemiHybrid;
    options.Hub.BaseUrl = "https://auth.example.com";
});
```

These snippets show **mode selection**, not complete production setup. For JWT modes, configure compatible issuer, audience, algorithms, verification keys, and device policy. For Remote Hub validation, configure the authoritative Hub address. A matching mode name alone does not establish cryptographic or credential compatibility.

`AllowedModes` restricts which modes a server permits; it does **not** select a mode. For profile-specific selection use `ApplicationProfileModes`, or choose `AuthMode` when the server should enforce one mode for all profiles. The two explicit selection mechanisms are mutually exclusive.

See [Application Profiles](/docs/fundamentals/application-profiles), [Server Options](/docs/configuration/server-options), and [Advanced Configuration](/docs/configuration/advanced-configuration) for the full configuration rules.

## Can i change the authentication mode later and safely?

**Yes. Changing the authentication mode is primarily a configuration change, not an application rewrite.**

All four authentication modes share the same UltimateAuth APIs, authentication flows, client abstractions, user management, credential management, and authorization architecture.

When using UltimateAuth's unified APIs, switching modes does not require changes to your application-level authentication code.

Your login forms, authentication services, client integration, user accounts, credentials, roles, and permissions remain unchanged. No database schema migration is required solely because of a mode change.

To switch modes:

1. Change the authentication mode in your configuration.
2. Align the relevant server and Resource API settings, including cryptographic configuration where required.
3. Retire incompatible authentication credentials and require users to sign in again as necessary.

Existing sessions and tokens are not automatically converted between authentication modes. Treat the transition as a controlled configuration change, similar to replacing a signing key.

Application code that explicitly depends on mode-specific features, such as session identifiers or JWT-specific claims, may require adjustments.

### Start simple, evolve when needed

You do not need to anticipate every future authentication requirement.

Start with PureOpaque if simple session-based authentication meets your needs. Switch to Hybrid, SemiHybrid, or PureJwt when your requirements change — or move back to a simpler mode whenever appropriate.

Authentication modes are not permanent architectural commitments, nor are they stages of application maturity.

**Change your authentication strategy, not your application architecture.**

## Security rules that apply to every mode

### Device mismatch is a policy, not an authentication mode

The device mismatch policy is configured independently of the authentication mode. `Reject` enforces the configured device match; `Allow` permits the request-device mismatch where supported. Allowing a different request device **does not rewrite the credential's original device binding**.

For JWT modes, automatic device rebinding (`AllowAndRebind`) is not supported by the current built-in Resource API validation implementation. Do not treat `Allow` as implicit rebinding.

### JWT validity and current authorization are different

JWTs carry claims issued at a point in time. A valid JWT can contain stale role or permission data. `HubValidated` checks current session lineage; it should not be read as an automatic guarantee that every authorization claim was reloaded. Define application authorization and user-status requirements explicitly.

### Session revocation and token revocation are different

Session-backed requests reject a revoked session when session validation runs. JWT-only requests can remain valid until their expiry. Refresh-token revocation stops future rotation; it does not erase access tokens already held by clients.

### Cookie and header security still matter

`HttpOnly`, `Secure`, `SameSite`, CSRF protection, token confidentiality, and XSS defenses depend on credential transport and application architecture, not just authentication mode. JWT signatures do not encrypt claims.

## Where to go next

This page helps you **choose an authentication mode**. Keep detailed configuration, endpoint contracts, and lifecycle internals in their dedicated guides:

- [Authentication Model](/docs/fundamentals/auth-model) — Identity, server authority, and lineage concepts.
- [Runtime Architecture](/docs/fundamentals/runtime-architecture) — Integrated Hub, distributed Hub, and Resource API boundaries.
- [Request Lifecycle](/docs/fundamentals/request-lifecycle) — How authentication and authorization are applied to requests.
- [Server Options](/docs/configuration/server-options) — Effective modes, token lifetimes, and validation settings.
- [Refresh Flow](/docs/auth-flows/refresh-flow) and [Logout Flow](/docs/auth-flows/logout-flow) — Credential continuation and termination.

**Rule of thumb:** Prefer the simplest mode that meets your *revocation and authorization freshness requirements*. Use SemiHybrid when the distinction between `Standard` and `HubValidated` is a deliberate part of your API design—not simply because JWTs appear faster.
