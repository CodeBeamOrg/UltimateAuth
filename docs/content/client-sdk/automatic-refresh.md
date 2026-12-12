---
title: Automatic Refresh
order: 3
group: client
---

# Automatic Refresh

Authentication should not become an application-level scheduling problem.

UltimateAuth provides a coordinated refresh mechanism that can renew authentication before a protected request, recover from supported authentication challenges, or maintain authentication through background execution.

Applications do not need to implement their own token expiration timers, refresh locks, or authentication retry pipelines when using the supported UltimateAuth client operations.

The same client architecture supports different authentication modes and credential lifecycles without requiring applications to implement a separate refresh strategy for each mode.

## 1. Getting Started

Automatic refresh is available through the UltimateAuth Client SDK and its supported platform integrations.

For Blazor applications, register the client as usual:

```csharp
builder.Services.AddUltimateAuthClientBlazor();
```

Proactive and reactive refresh are enabled by default. Background refresh is opt-in.

The following configuration makes the defaults explicit:

```csharp
builder.Services.AddUltimateAuthClientBlazor(options =>
{
    options.AutoRefresh.Proactive = true;
    options.AutoRefresh.Reactive = true;
    options.AutoRefresh.Background = false;

    options.AutoRefresh.Interval = TimeSpan.FromMinutes(5);
    options.AutoRefresh.RefreshBeforeExpiration = TimeSpan.FromMinutes(1);
});
```

Once authentication is established, supported client operations participate in refresh coordination automatically.

For example:

```csharp
var result = await UAuthClient.Resource
    .GetAsync<List<Product>>("/api/products");

if (result.IsSuccess)
{
    products = result.Value;
}
```

The application does not need to check token expiration or explicitly refresh authentication before every request.

For client registration and configuration, see [Client Options](/docs/configuration/client-options).

## 2. Three Automatic Refresh Strategies

UltimateAuth provides three independently configurable automatic refresh strategies.

| Strategy | Trigger | Enabled by default |
|---|---|---|
| Proactive | Before an eligible authenticated request | Yes |
| Reactive | After a supported authentication challenge | Yes |
| Background | When the background coordinator reaches its refresh schedule | No |

These strategies complement each other. They share the same refresh coordination and credential management infrastructure.

Enabling multiple strategies does not create independent refresh pipelines.

### Proactive Refresh

Proactive refresh checks whether authentication is eligible for renewal before sending a supported authenticated request.

When refresh is due, the client attempts to renew authentication first.

```mermaid
flowchart TD
    A[Application Request]
    A --> B{Refresh Due?}

    B -->|No| C[Send Request]
    B -->|Yes| D[Refresh Authentication]

    D --> E[Process Refresh Outcome]
    E --> C
```

This avoids unnecessary authentication challenges when the client already knows that renewal is appropriate.

For example, when a JWT is approaching expiration:

```text
POST /auth/refresh    -> 204
GET  /api/products    -> 200
```

Without proactive refresh, the application might first encounter an expired-token challenge.

Proactive refresh is particularly useful for applications that should renew authentication while being used, without continuously refreshing during inactivity.

> Tip: Keep proactive refresh enabled even when background refresh is disabled. Request-driven renewal provides authentication continuity without requiring a continuously running refresh timer.

### Reactive Refresh

```mermaid
sequenceDiagram
    participant A as Application
    participant C as UltimateAuth Client
    participant R as Resource API
    participant H as Authentication Host

    A->>C: Eligible authenticated request
    C->>R: Send request
    R-->>C: 401 Unauthorized

    C->>H: Refresh authentication
    H-->>C: Refresh succeeded

    C->>R: Replay eligible request
    R-->>C: Successful response
    C-->>A: Result
```

Reactive refresh attempts to recover from a supported authentication challenge.

When a protected request is rejected before application execution, the client can attempt refresh and replay the original request using a renewed access token.

```text
GET  /api/products    -> 401
POST /auth/refresh    -> 204
GET  /api/products    -> 200
```

Reactive refresh is a recovery mechanism rather than the primary refresh schedule.

It is useful when:

- A token expires between preparation and request execution.
- An application resumes after being suspended.
- The server rejects an access token that the client expected to remain valid.
- A concurrent request has already renewed the access token.

The client does not blindly retry every unsuccessful request.

Recovery requires a supported authentication challenge and an appropriate access-token lifecycle.

A request is replayed at most once through this recovery pipeline.

The following responses do not independently trigger authentication recovery:

- `403 Forbidden`
- `429 Too Many Requests`
- Arbitrary application-generated `401` responses
- Network failures
- Server errors

Reactive recovery currently requires a usable access-token context for safe replay. Cookie-only session authentication does not receive the same automatic replay behavior.

> Tip: Proactive refresh reduces the number of expected authentication challenges. Reactive refresh remains useful as a fallback for expiration races and unexpected authentication rejection.

### Background Refresh

Background refresh allows the client coordinator to initiate renewal without waiting for an application request.

Enable it explicitly:

```csharp
builder.Services.AddUltimateAuthClientBlazor(options =>
{
    options.AutoRefresh.Background = true;
});
```

Background refresh is useful for applications that need to maintain authentication during periods without protected requests.

Examples include:

- Operational dashboards.
- Monitoring applications.
- Long-running interactive workspaces.
- Applications where users spend significant time editing local state before submitting it.

Background refresh requires an active client coordinator and an execution environment capable of running it.

It cannot guarantee renewal while a browser tab is suspended, a device is offline, an application has been closed, or its execution environment has stopped.

Server-side expiration, revocation, and refresh policies continue to apply.

> Tip: Enable background refresh because your application needs independent authentication renewal, not simply because it supports long-lived sessions.

## 3. How Refresh Timing Works

UltimateAuth uses a shared refresh schedule.

The schedule adapts to the credential available to the client.

There are two primary scheduling mechanisms:

- Interval-based scheduling.
- JWT expiration-based scheduling.

Applications do not need to run both mechanisms as independent timers.

### Interval-Based Scheduling

When the client has an established authentication context without a managed JWT access token, refresh eligibility is determined by `Interval`.

```csharp
options.AutoRefresh.Interval = TimeSpan.FromMinutes(5);
```

The interval is measured from the establishment of the authenticated schedule or the last successful refresh.

For example:

```text
12:00  Authentication established
12:02  Protected request
12:05  Refresh becomes eligible
12:08  Protected request triggers proactive refresh
12:08  Refresh succeeds
12:13  Refresh becomes eligible again
```

With background refresh disabled, no refresh request is sent at 12:05 simply because the interval has elapsed.

The next eligible authenticated request initiates renewal.

This scheduling mechanism is particularly useful for opaque session authentication.

### JWT Expiration-Based Scheduling

When a managed JWT access token is available, the client uses its expiration time.

```csharp
options.AutoRefresh.RefreshBeforeExpiration = TimeSpan.FromMinutes(1);
```

For example:

```text
12:00  Access token issued
12:09  Refresh becomes eligible
12:10  Access token expires
```

The client becomes eligible for refresh one minute before expiration.

If the configured threshold is greater than or equal to the remaining token lifetime when its schedule is initialized, UltimateAuth reduces the effective threshold to half of that remaining lifetime.

This prevents short-lived access tokens from immediately entering a continuous refresh cycle.

For example, a newly received token with a remaining lifetime of 30 seconds and a configured refresh threshold of one minute becomes eligible after approximately 15 seconds.

The schedule belongs to the credential itself. Repeated validation or repeated schedule checks do not continuously postpone its refresh time.

### Interval vs. RefreshBeforeExpiration

| Option | Used when |
|---|---|
| `Interval` | Authentication uses an interval-based schedule without a managed JWT |
| `RefreshBeforeExpiration` | A managed JWT access token provides an expiration time |

These options describe alternative scheduling mechanisms rather than competing refresh timers.

Both proactive and background refresh use the applicable shared schedule.

Reactive refresh responds to authentication challenges independently of scheduled eligibility.

## 4. Authentication Modes

Refresh behavior depends on both the authentication mode and the credentials delivered to the client.

| Mode | Typical scheduling | Refresh behavior |
|---|---|---|
| PureOpaque | Interval | Continue an existing server-side session |
| Hybrid | Interval or JWT expiration, depending on the managed credential | Validate session continuity and rotate refresh credentials |
| PureJwt | JWT expiration | Rotate refresh credentials and obtain a replacement access token |
| SemiHybrid | JWT expiration when supported | JWT renewal with server-managed lifecycle state |

PureOpaque does not require a separate access-token and refresh-token pair.

Its refresh operation may update recorded session activity and extend session expiration according to server policy.

Hybrid combines server-authoritative session state with additional credential lifecycles. The actual client schedule depends on the credential delivered and managed by the client.

PureJwt uses session-independent JWT authentication with a stateful refresh-token lifecycle.

### Cookie-Only Authentication

Automatic refresh does not require the application to possess a readable access token.

For example, PureOpaque can use a server-managed session cookie with interval-based proactive or background refresh.

The client can initiate the refresh operation without reading the session credential from the cookie.

Reactive access-token replay has additional requirements and should not be assumed to work identically for cookie-only authentication.

For a complete comparison, see [Authentication Modes](/docs/fundamentals/auth-modes).

## 5. Choose the Right Strategy

### Recommended Default

For most interactive applications:

```csharp
options.AutoRefresh.Proactive = true;
options.AutoRefresh.Reactive = true;
options.AutoRefresh.Background = false;
```

This configuration renews authentication when supported application activity requires it and provides reactive recovery where available.

It avoids continuously sending refresh requests simply because an application remains open.

### Continuous Authentication Maintenance

For applications that need independent renewal:

```csharp
options.AutoRefresh.Proactive = true;
options.AutoRefresh.Reactive = true;
options.AutoRefresh.Background = true;
```

The strategies share refresh coordination, so overlapping refresh triggers do not independently rotate the same credential within the client scope.

### Reactive-Only Recovery

For specialized applications that prefer recovery after authentication challenges:

```csharp
options.AutoRefresh.Proactive = false;
options.AutoRefresh.Reactive = true;
options.AutoRefresh.Background = false;
```

This configuration is primarily useful with managed, renewable access tokens.

It may introduce an additional failed request before successful recovery.

It is not a replacement for session maintenance in cookie-only opaque authentication.

### Manual Refresh Only

Applications can disable all three automatic strategies:

```csharp
options.AutoRefresh.Proactive = false;
options.AutoRefresh.Reactive = false;
options.AutoRefresh.Background = false;
```

Explicit refresh remains available:

```csharp
var result = await UAuthClient.Flows.RefreshAsync();
```

Disabling automatic refresh strategies does not necessarily disable initial authentication recovery performed by the client state integration.

## 6. Why Proactive Refresh Is Efficient

Consider an application that remains open for eight hours but receives authenticated application requests during only two hours.

With a five-minute refresh interval:

- Background refresh could attempt renewal throughout the eight-hour period.
- Proactive refresh attempts renewal only when an eligible authenticated request is made.

Under simplified conditions with sufficiently frequent requests:

| Strategy | Illustrative refresh attempts |
|---|---:|
| Background refresh | 96 |
| Proactive refresh | Approximately 24 |

This represents approximately 75% fewer refresh attempts in this example.

Actual results depend on the distribution of requests, successful refresh times, authentication validity, rate limiting, and execution environment.

Proactive refresh is request-driven, not a direct measurement of human activity.

An application that continuously polls protected endpoints may continue renewing authentication even when the user is not interacting with its interface.

> Tip: If preserving meaningful idle expiration is important, review automatic application polling as well as background refresh configuration.

## 7. Coordinated Refresh and Concurrent Requests

A common authentication problem occurs when multiple requests discover that an access token needs renewal at the same time.

Concurrent rotation can introduce unnecessary traffic, conflicting credential updates, or refresh-token reuse.

UltimateAuth coordinates refresh through a shared single-flight mechanism.

```mermaid
flowchart TD
    subgraph Uncoordinated[Without Coordination]
        A1[Request A] --> R1[Refresh A]
        A2[Request B] --> R2[Refresh B]
        A3[Request C] --> R3[Refresh C]
    end

    subgraph Coordinated[With Coordination]
        B1[Request A] --> R[Shared Refresh Execution]
        B2[Request B] --> R
        B3[Request C] --> R

        R --> U[Updated Authentication]
    end
```

Concurrent callers can wait for the same refresh execution rather than independently sending refresh requests.

The coordination infrastructure is shared by proactive, reactive, background, manual, and initial recovery operations.

The client also tracks authentication lifecycle and credential changes to prevent stale refresh results from overwriting a newer client authentication context.

For example:

- A user logs out while a refresh is in progress.
- A different user signs in before an earlier refresh completes.
- A delayed authentication challenge arrives after another request has already renewed the access token.

The client can reject stale results or reuse an already renewed credential where appropriate.

This coordination applies within the current client scope.

It does not provide distributed locking across browser tabs, independent applications, or multiple devices.

Server-side rotation and replay protection remain essential.

See [Refresh Rotation & Replay Protection](/docs/security/refresh-rotation).

## 8. Safe Authentication Recovery and Request Replay

Automatic request replay must distinguish authentication rejection from application execution.

UltimateAuth uses an authentication recovery response marker for supported authentication challenges.

The client does not interpret every `401 Unauthorized` response as permission to replay an operation.

This distinction matters for requests that modify application state:

```csharp
var result = await UAuthClient.Resource.PostAsync<Order>("/api/orders", request);
```

Supported resource operations can participate in authentication recovery regardless of their HTTP method.

However, authentication replay is limited to the supported recovery contract and requires an appropriate renewed credential.

It is not a general-purpose HTTP retry policy.

Applications should not emit the authentication recovery marker from business logic after performing a mutation.

A custom endpoint that performs side effects before returning an authentication challenge can violate the assumptions required for safe replay.

Business-level idempotency remains important for operations that must tolerate retries from networks, proxies, or other infrastructure.

### Which Requests Participate?

Automatic request preparation and recovery are available through:

- Supported authenticated UltimateAuth Client SDK operations.
- The UltimateAuth Resource Client.
- Other integrations explicitly connected to the refresh recovery infrastructure.

Not every authentication flow or SDK endpoint necessarily participates in automatic request replay.

An arbitrary `HttpClient` request, direct JavaScript fetch, or server-side service invocation does not automatically enter this pipeline.

For protected application API integration, see [Resource API Requests](/docs/client-sdk/resource-api-requests).

## 9. Session Touch, Sliding Expiration, and Idle Timeout

Client refresh scheduling and server session policies are separate responsibilities.

Consider the following server configuration:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Token.SessionIdLifetime = TimeSpan.FromDays(7);
    options.Session.SlidingExpiration = true;
    options.Session.TouchInterval = TimeSpan.FromMinutes(5);
    options.Session.IdleTimeout = TimeSpan.FromDays(4);
});
```

And the following client configuration:

```csharp
builder.Services.AddUltimateAuthClientBlazor(options =>
{
    options.AutoRefresh.Interval = TimeSpan.FromMinutes(10);
    options.AutoRefresh.Proactive = true;
    options.AutoRefresh.Background = false;
});
```

Each option serves a different purpose.

| Option | Responsibility |
|---|---|
| `AutoRefresh.Interval` | Client refresh eligibility |
| `Session.TouchInterval` | Minimum interval for ordinary server-side session touches |
| `Session.SlidingExpiration` | Whether a successful touch can extend session expiration |
| `Session.IdleTimeout` | Maximum permitted time without recorded session activity |
| `Token.SessionIdLifetime` | Session expiration policy |
| `Session.MaxLifetime` | Maximum chain lifetime when configured |

### Refresh Does Not Always Touch a Session

A refresh request can succeed without changing server-side session state.

For example:

```csharp
options.Session.TouchInterval = TimeSpan.FromMinutes(5);
```

If the client attempts refresh every 30 seconds, ordinary refresh requests may return `NoOp` until the server touch interval has elapsed.

This is valid behavior, but it can produce unnecessary refresh traffic.

For interval-based opaque authentication, a useful starting point is:

```text
TouchInterval <= AutoRefresh.Interval
```

This is a configuration recommendation rather than a universal requirement.

JWT expiration and refresh-token rotation may require renewal independently of the server touch interval.

Explicit server-side force-touch behavior may also bypass the ordinary touch interval.

### Sliding Expiration

A successful session touch may extend expiration when sliding expiration is enabled.

Both proactive and background refresh can participate in this behavior.

The server remains responsible for applying the session lifetime and any configured maximum lifetime.

Refresh cannot revive a session that has already expired or bypass an applicable absolute lifetime limit.

### Idle Timeout

Idle expiration is based on recorded server-side session activity.

It is not necessarily reset by every protected request.

With proactive refresh, ordinary requests that occur before refresh eligibility may not update the server's recorded activity.

Consequently, the recorded idle duration can differ from the time since the user's last interaction.

Configure the refresh interval and touch interval with sufficient margin below the idle timeout.

For example:

```text
TouchInterval:        1 minute
AutoRefresh.Interval: 5 minutes
IdleTimeout:         30 minutes
```

This configuration provides more scheduling margin than using a refresh interval close to the idle timeout.

It still does not guarantee that a session will remain valid without a timely eligible request.

Background refresh can keep recorded activity current even when the user is inactive. This may be desirable for continuous workspaces, but it may also prevent idle expiration from reflecting human inactivity.

> Tip: If the purpose of IdleTimeout is to expire inactive user sessions, prefer request-driven renewal and avoid unnecessary protected polling.

See [Session Model & Lifecycle](/docs/sessions-devices/session-lifecycle) and [Server Options](/docs/configuration/server-options).

## 10. Rate Limiting and Refresh Backoff

Refresh is an authentication operation and remains subject to server-side rate limiting.

When the server returns `429 Too Many Requests`, the client observes the applicable retry delay instead of immediately starting another refresh attempt.

A rate-limited refresh does not independently mean that the user has been logged out.

The client can preserve the existing authentication context while renewal is temporarily unavailable.

Whether an application request can continue depends on the available credential and its validity.

UltimateAuth also applies automatic refresh backoff when a successful refresh does not rotate an existing JWT.

This prevents repeated proactive or background attempts from creating a tight refresh loop.

A successful refresh response does not make an expired access token valid again.

Applications should handle unsuccessful request results normally and must not assume that every refresh attempt produces usable replacement credentials.

See [Rate Limiting](/docs/security/rate-limiting).

## 11. Manual Refresh and Authentication Recovery

Automatic refresh does not remove explicit authentication operations.

Applications can still request refresh directly:

```csharp
var result = await UAuthClient.Flows.RefreshAsync();

if (result.IsSuccess)
{
    // Authentication continuation succeeded.
}
else if (result.Outcome == RefreshOutcome.ReauthRequired)
{
    // Authentication must be established again.
}
```

Manual refresh participates in the shared coordination infrastructure.

It does not bypass server expiration, rotation, revocation, or rate-limiting policies.

### Authentication Recovery After Reload

A client may start without a managed access token, for example after a full browser reload.

When a compatible refresh credential remains available, the client can attempt authentication recovery.

```csharp
var result = await UAuthClient.Flows.RecoverAsync();
```

Initial recovery differs from reactive request replay.

Its purpose is to restore authentication when the client does not currently have usable access material.

Recovery remains subject to server policy and browser credential availability.

See [Authentication](/docs/client-sdk/authentication).

## 12. Refresh Outcomes

Refresh is not synonymous with token rotation.

The result depends on the authentication mode and the server's refresh policy.

| Outcome | Meaning |
|---|---|
| `NoOp` | Authentication continuation succeeded without requiring a session update |
| `Touched` | Recorded session activity was updated |
| `Rotated` | Refresh credentials were rotated |
| `Success` | Generic successful refresh |
| `ReauthRequired` | Authentication cannot safely continue through the attempted refresh |

Applications should inspect `RefreshResult.IsSuccess` rather than requiring a particular successful outcome.

Detailed refresh outcomes may depend on the server diagnostics configuration:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Diagnostics.EnableRefreshDetails = true;
});
```

A generic success result does not necessarily mean that a session was touched or that a token was rotated.

For server-side execution details, see [Refresh Flow](/docs/auth-flows/refresh-flow).

## 13. Client Diagnostics

UltimateAuth exposes refresh diagnostics through `UAuthClientDiagnostics`.

A Blazor component can inject the diagnostics service:

```razor
@using CodeBeam.UltimateAuth.Client.Diagnostics
@inject UAuthClientDiagnostics Diagnostics
```

The available counters distinguish refresh operations by their initiating trigger.

| Property | Meaning |
|---|---|
| `ProactiveRefreshCount` | Proactive transport attempts |
| `ReactiveRefreshCount` | Reactive transport attempts |
| `BackgroundRefreshCount` | Background transport attempts |
| `ManualRefreshCount` | Explicit manual transport attempts |
| `RecoveryRefreshCount` | Authentication recovery transport attempts |
| `AutomaticRefreshCount` | Combined proactive, reactive, and background attempts |
| `RefreshAttemptCount` | Total transport attempts |

Counters represent transport attempts, not individual callers waiting for a shared refresh execution.

Locally deferred operations do not independently increment transport attempt counters.

Outcome counters are also available:

- `RefreshTouchedCount`
- `RefreshRotatedCount`
- `RefreshNoOpCount`
- `RefreshSuccessCount`
- `RefreshReauthRequiredCount`

### Refresh Eligibility vs. Background Scheduling

Two diagnostic timestamps describe different aspects of refresh timing.

```csharp
var eligibleAt = Diagnostics.NextRefreshEligibleAt;
var backgroundAt = Diagnostics.NextAutomaticRefreshAt;
```

`NextRefreshEligibleAt` describes the initialized refresh schedule for the current authentication context.

`NextAutomaticRefreshAt` describes the next attempt scheduled by the background coordinator.

With proactive refresh enabled and background refresh disabled, the eligibility timestamp can be available while the background timestamp remains null.

Eligibility does not guarantee that a request will be sent at that time.

Temporary backoff, rate limiting, authentication changes, and execution environment constraints can affect actual execution.

Reading diagnostics does not initiate a refresh or initialize a new JWT refresh schedule.

### Observing Changes in Blazor

Components can subscribe to diagnostic changes:

```razor
@implements IDisposable

<div>
    Proactive attempts: @Diagnostics.ProactiveRefreshCount
</div>

<div>
    Background attempts: @Diagnostics.BackgroundRefreshCount
</div>

@code {
    protected override void OnInitialized()
    {
        Diagnostics.Changed += OnDiagnosticsChanged;
    }

    private void OnDiagnosticsChanged()
    {
        _ = InvokeAsync(StateHasChanged);
    }

    public void Dispose()
    {
        Diagnostics.Changed -= OnDiagnosticsChanged;
    }
}
```

Use diagnostic notifications to update application displays.

Avoid initiating authentication operations synchronously from diagnostic event handlers.

For a countdown display, a local UI timer can update the displayed remaining time without sending authentication requests.

### Client Scope

Diagnostics describe the current client scope.

They are not application-wide telemetry, server-wide counters, or persistent per-user audit records.

Counters may accumulate across authentication changes within the same client scope.

Applications that need centralized monitoring should use an appropriate telemetry or logging integration.

## 14. Troubleshooting

### Refresh Never Runs When the Application Is Idle

**Cause:** Background refresh is disabled.

**Solution:** This is expected with proactive refresh. Send a supported authenticated request after refresh eligibility is reached, or enable background refresh if independent renewal is required.

### Refresh Succeeds but Session Expiration Does Not Change

**Cause:** The server may return `NoOp`, sliding expiration may be disabled, or a maximum lifetime may prevent further extension.

**Solution:** Review server session policies and detailed refresh outcomes.

### Too Many Refresh Requests Return NoOp

**Cause:** The client refresh interval may be shorter than the server touch interval.

**Solution:** Align the intervals for opaque session authentication.

### A Short-Lived JWT Refreshes Earlier Than Expected

**Cause:** The configured refresh threshold may be greater than the remaining token lifetime.

**Solution:** UltimateAuth clamps the effective threshold when initializing the schedule. Review the access-token lifetime and refresh threshold together.

### A 401 Response Does Not Trigger Reactive Refresh

**Cause:** The response may not represent a supported authentication challenge, the operation may not participate in recovery, or a renewable managed access token may be unavailable.

**Solution:** Verify the request integration, credential delivery, authentication recovery marker, and reactive configuration.

For cross-origin browser requests, ensure the required response headers are exposed through CORS.

### Background Refresh Is Enabled but Not Running

**Cause:** The client coordinator may not be started, authentication may not be established, or the application execution environment may be suspended.

**Solution:** Review the client integration and coordinator diagnostics.

### Authentication Expires Despite Automatic Refresh

**Cause:** The session, refresh token, or authentication chain may have expired or been revoked. A required credential may also be unavailable.

**Solution:** Handle reauthentication appropriately. Automatic refresh cannot override server security policy.

## 15. Configuration Reference

| Option | Default | Purpose |
|---|---|---|
| `Proactive` | `true` | Refresh before eligible authenticated requests |
| `Reactive` | `true` | Recover from supported authentication challenges |
| `Background` | `false` | Enable independent background refresh |
| `Interval` | 5 minutes | Interval-based refresh eligibility |
| `RefreshBeforeExpiration` | 1 minute | JWT expiration-based refresh threshold |

The effective interval defaults to five minutes after client option configuration.

The equivalent configuration can be expressed through appsettings.json:

```json
{
  "UltimateAuth": {
    "Client": {
      "AutoRefresh": {
        "Proactive": true,
        "Reactive": true,
        "Background": false,
        "Interval": "00:05:00",
        "RefreshBeforeExpiration": "00:01:00"
      }
    }
  }
}
```

## Summary

UltimateAuth separates authentication renewal from application business logic.

Proactive refresh provides efficient request-driven renewal.

Reactive refresh provides recovery from supported authentication challenges.

Background refresh provides independent renewal when the application requires it.

All strategies share refresh coordination and credential lifecycle management within the current client scope.

The recommended starting point is proactive and reactive refresh with background refresh disabled.

Enable additional behavior according to the application's continuity requirements rather than implementing independent authentication timers and retry mechanisms.

## Related Documentation

- [Authentication](/docs/client-sdk/authentication) — Login, logout, manual refresh, and authentication recovery.
- [Resource API Requests](/docs/client-sdk/resource-api-requests) — Protected application requests and supported recovery behavior.
- [Client Options](/docs/configuration/client-options) — Client configuration reference.
- [Server Options](/docs/configuration/server-options) — Server authentication and session policies.
- [Authentication Modes](/docs/fundamentals/auth-modes) — Credential and authentication lifecycle differences.
- [Refresh Flow](/docs/auth-flows/refresh-flow) — Server-side refresh execution.
- [Session Model & Lifecycle](/docs/sessions-devices/session-lifecycle) — Session expiration, touch, and sliding expiration.
- [Refresh Rotation & Replay Protection](/docs/security/refresh-rotation) — Refresh-token concurrency and replay protection.
- [Rate Limiting](/docs/security/rate-limiting) — Authentication rate limits and server enforcement.
