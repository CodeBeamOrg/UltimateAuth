---
title: Advanced Configuration
order: 4
group: configuration
---

# Advanced Configuration

UltimateAuth supports advanced customization of authentication behavior through effective server options, authentication mode resolution, dependency injection, custom infrastructure, and lifecycle events.

These mechanisms serve different purposes:

- **Options** define configurable behavior.
- **Effective options** adapt that behavior to the selected authentication mode.
- **Resolvers** determine information required by authentication flows.
- **Authorities and validators** participate in security decisions.
- **Stores** persist authentication and application state.
- **Events** allow applications to react to completed operations.

Most applications should begin with the standard Server and Client options. Advanced customization becomes useful when an application needs specialized authentication behavior, custom infrastructure, or integration with existing systems.

This guide explains the supported extension mechanisms, their execution order, and the security boundaries developers must preserve.

## 1. Configuration Versus Extensibility

UltimateAuth distinguishes between configuring existing behavior and replacing an implementation.

For example, changing a session lifetime is configuration:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Token.SessionIdLifetime = TimeSpan.FromHours(8);
});
```

Providing a custom clock is an infrastructure extension:

```csharp
builder.Services.AddSingleton<IClock, ApplicationClock>();
```

`ApplicationClock` is an implementation supplied by your application.

These approaches are not interchangeable.

| Requirement | Recommended mechanism |
|---|---|
| Change session lifetime | Server options |
| Change token lifetime for a specific mode | `ConfigureMode()` |
| Select authentication mode differently | `IEffectiveAuthModeResolver` |
| Resolve tenants from a custom source | `ITenantIdResolver` |
| Customize login decisions | `ILoginAuthority` |
| Supply signing keys | `IJwtSigningKeyProvider` |
| Persist sessions in another backend | Store implementation |
| React to successful login | `UAuthEvents` |
| Add application-specific access rules | Policies |

Prefer the most specific supported mechanism rather than replacing an entire authentication component.

## 2. Understanding Effective Server Options

The server does not necessarily use the original `UAuthServerOptions` instance unchanged for every authentication flow.

Instead, UltimateAuth can resolve an effective configuration based on the application profile and authentication mode.

The relevant types are:

```csharp
IEffectiveServerOptionsProvider
EffectiveUAuthServerOptions
IEffectiveAuthModeResolver
```

### Configured Options

`UAuthServerOptions` represents the application's configured server settings.

For example:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Token.SessionIdLifetime = TimeSpan.FromHours(8);
    options.Token.Issuer = "MyApplication";
});
```

These settings form the base configuration.

### Effective Options

The provider produces an `EffectiveUAuthServerOptions` instance containing:

```csharp
public sealed class EffectiveUAuthServerOptions
{
    public UAuthMode Mode { get; init; }
    public UAuthServerOptions Options { get; init; } = default!;
}
```

`Mode` identifies the resolved authentication mode.

`Options` contains the effective server configuration for that mode.

The effective configuration is derived from the original settings rather than replacing the application's registered options globally.

## 3. Effective Configuration Resolution

The current `EffectiveServerOptionsProvider` follows this sequence:

```mermaid
flowchart TD
    A[Configured UAuthServerOptions]
    A --> B[Resolve Authentication Mode]
    B --> C[Clone Base Options]
    C --> D[Apply Mode Defaults]
    D --> E[Apply ConfigureMode Overrides]
    E --> F[EffectiveUAuthServerOptions]
```

In simplified form:

```csharp
var original = baseOptions.Value;

var mode = modeResolver.Resolve(applicationProfile);

var options = original.Clone();

ConfigureDefaults.ApplyModeDefaults(mode, options);

if (original.ModeConfigurations.TryGetValue(mode, out var configure))
{
    configure(options);
}

return new EffectiveUAuthServerOptions
{
    Mode = mode,
    Options = options
};
```

This execution order is important.

**Mode defaults are applied after the original configuration is cloned.**

Consequently, certain values configured globally may be replaced by mode-specific defaults.

Explicit mode overrides are applied last.

### What Changes Between Requests?

Different application profiles can resolve to different authentication modes.

The provider therefore can produce different effective configurations for different application profiles.

However, this does not mean every setting is independently recalculated from arbitrary request data.

In the current implementation, mode selection is based on the supplied `UAuthApplicationProfile`.

The provider also accepts tenant context, but the default effective-options construction does not apply an additional tenant-specific configuration override.

Applications should not assume that per-tenant options customization exists automatically.

## 4. Default Authentication Mode Resolution

The default `EffectiveAuthModeResolver` maps application profiles to authentication modes.

| Application Profile | Default Mode |
|---|---|
| `BlazorServer` | `PureOpaque` |
| `WebServer` | `Hybrid` |
| `BlazorWasm` | `Hybrid` |
| `Maui` | `Hybrid` |
| `UAuthHub` | `Hybrid` |
| `ResourceApi` | `Hybrid` |
| `Api` | `Hybrid` |
| Other / unknown | `Hybrid` |

These mappings describe the current default resolver.

They do not imply that every resolved mode is fully supported in the current release.

Applications should verify that their application profiles resolve to a supported authentication mode before deploying.

### AllowedModes Is Not a Mode Selector

For example:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.AllowedModes =
    [
        UAuthMode.PureOpaque,
        UAuthMode.Hybrid
    ];
});
```

This restricts which modes are allowed.

It does not instruct the resolver to choose `Hybrid` for every client.

Mode selection and mode restrictions are separate responsibilities.

## 5. Configure Authentication Modes

Use the public `ConfigureMode()` extension to customize settings for a particular authentication mode.

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.ConfigureMode(UAuthMode.Hybrid, mode =>
    {
        mode.Token.AccessTokenLifetime = TimeSpan.FromMinutes(5);
    });
});
```

This configuration changes the effective access token lifetime for `Hybrid`.

It does not change the effective `PureOpaque` configuration.

### Why ConfigureMode Matters

Consider this configuration:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Token.AccessTokenLifetime = TimeSpan.FromMinutes(30);
});
```

The current `Hybrid` mode defaults explicitly set:

```csharp
Token.AccessTokenLifetime = TimeSpan.FromMinutes(10);
```

Because mode defaults are applied after the base options are cloned, the effective `Hybrid` access token lifetime becomes ten minutes rather than thirty.

To override that behavior, use:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.ConfigureMode(UAuthMode.Hybrid, mode =>
    {
        mode.Token.AccessTokenLifetime = TimeSpan.FromMinutes(30);
    });
});
```

The explicit mode override is applied after the mode defaults.

### Configure Multiple Modes

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.ConfigureMode(UAuthMode.Hybrid, mode =>
    {
        mode.Token.AccessTokenLifetime = TimeSpan.FromMinutes(10);
    });

    options.ConfigureMode(UAuthMode.PureOpaque, mode =>
    {
        mode.Session.IdleTimeout = TimeSpan.FromDays(3);
    });
});
```

Each override is associated with its specified mode.

### Important Limitations

`ConfigureMode()` configures the effective options for a mode.

It does not:

- Enable an unsupported authentication mode.
- Bypass the server's allowed-mode restrictions.
- Replace the authentication mode resolver.
- Automatically create a tenant-specific configuration.
- Guarantee that every combination of effective settings is safe.

The current implementation applies mode overrides during effective-options resolution.

Do not assume that every mode-specific combination receives the same startup validation as the original `UAuthServerOptions` instance.

Test mode overrides carefully, especially when changing token issuance, session lifetimes, or credential delivery.

## 6. Mode Defaults

UltimateAuth applies authentication-mode-specific defaults when resolving effective server options.

These defaults adapt the authentication infrastructure to the selected mode without requiring mode-specific application code.

### Mode-defined surrogate behavior

The effective authentication mode determines which surrogate kinds are supported and how they participate in authentication.

JWT and opaque token issuance are not independent mode-selection flags.

Applications select the authentication strategy through `AuthMode` or `ApplicationProfileModes`.

### Mode-specific configuration behavior

| Mode | Relevant defaults |
|---|---|
| PureOpaque | Session-based continuation, longer default idle timeout and touch interval |
| Hybrid | Authoritative session validation with separate token lifecycle |
| SemiHybrid | JWT authentication with server-managed session lineage |
| PureJwt | Session-independent JWT authentication without session touch |

Mode defaults also configure applicable surrogate transport and cookie lifetime behavior.

### Global values and mode overrides

Token lifetimes can be configured globally.

Mode-specific overrides allow applications to customize the effective configuration for particular authentication modes.

The effective configuration is resolved from the configured values, applicable mode defaults, and explicit mode-specific overrides.

Use `ConfigureMode()` when a configuration value must differ between authentication modes.

See [Server Options](/docs/configuration/server-options) for the available token and session properties.

### Validation requirements are independent of mode selection

SemiHybrid supports Standard and HubValidated authentication requirements without introducing additional authentication modes.

The validation requirement determines whether a particular operation needs authoritative session validation.

This allows applications to tune authentication behavior without introducing mode-specific client integration.

## 7. Inspect Effective Options

Advanced integrations can use `IEffectiveServerOptionsProvider` to inspect configured and effective server options.

The interface exposes:

```csharp
public interface IEffectiveServerOptionsProvider
{
    UAuthServerOptions GetOriginal(HttpContext context);
    EffectiveUAuthServerOptions GetEffective(HttpContext context, UAuthApplicationProfile applicationProfile);
    EffectiveUAuthServerOptions GetEffective(TenantKey tenant, UAuthApplicationProfile applicationProfile);
}
```

### Inspect the Original Configuration

```csharp
var original = provider.GetOriginal(httpContext);
var configuredLifetime = original.Token.AccessTokenLifetime;
```

### Inspect the Effective Configuration

```csharp
var effective = provider.GetEffective(httpContext, UAuthApplicationProfile.BlazorWasm);
var mode = effective.Mode;
var lifetime = effective.Options.Token.AccessTokenLifetime;
```

This is useful when diagnosing unexpected differences between configured and runtime behavior.

For example, a globally configured access token lifetime may differ from the effective value because a mode template overrides it.

### Do Not Mutate the Original Options

`GetOriginal()` returns the original options instance.

Treat it as read-only application configuration.

Runtime customization should use the supported configuration mechanisms rather than mutating registered options during requests.

## 8. Custom Authentication Mode Resolution

UltimateAuth exposes:

```csharp
IEffectiveAuthModeResolver
```

The interface contains:

```csharp
public interface IEffectiveAuthModeResolver
{
    UAuthMode Resolve(UAuthApplicationProfile applicationProfile);
}
```

The default implementation selects the mode using the application profile.

An application can provide its own resolver when the default mapping does not meet its requirements.

### Custom Resolver Example

```csharp
public sealed class ApplicationAuthModeResolver : IEffectiveAuthModeResolver
{
    public UAuthMode Resolve(UAuthApplicationProfile applicationProfile)
    {
        return applicationProfile switch
        {
            UAuthApplicationProfile.BlazorServer => UAuthMode.PureOpaque,
            UAuthApplicationProfile.BlazorWasm => UAuthMode.Hybrid,
            UAuthApplicationProfile.Maui => UAuthMode.Hybrid,

            _ => UAuthMode.Hybrid
        };
    }
}
```

Register the implementation:

```csharp
builder.Services.AddSingleton<IEffectiveAuthModeResolver, ApplicationAuthModeResolver>();
builder.Services.AddUltimateAuthServer();
```

The server registers its default resolver using `TryAddSingleton`, so an existing registration can take precedence.

### Security Considerations

The custom resolver must return a mode compatible with the server's supported modes and security requirements.

Do not choose authentication modes based solely on untrusted client-provided values without appropriate validation.

Also note that the current resolver interface receives an application profile, not an arbitrary HTTP request context.

For more complex context-dependent selection, additional application integration may be necessary.

## 9. Dependency Injection Extension Points

UltimateAuth registers many internal services through dependency injection.

Several default registrations use `TryAddScoped` or `TryAddSingleton`, allowing applications to supply an implementation before the default registration is added.

For example:

```csharp
builder.Services.AddScoped<ISessionValidator, ApplicationSessionValidator>();
builder.Services.AddUltimateAuthServer();
```

The application-defined validator is registered before the UltimateAuth server's default registration.

Because the server uses `TryAddScoped` for this service, it does not add its default implementation when an existing registration is present.

### Registration Order Matters

For services registered using `TryAdd...`, prefer:

```csharp
builder.Services.AddScoped<ISessionValidator, ApplicationSessionValidator>();
builder.Services.AddUltimateAuthServer();
```

Do not assume that registering a replacement after the server will always produce the same behavior.

The result depends on the service's registration pattern and how it is resolved.

### Not Every Service Is Replaceable in the Same Way

Some UltimateAuth services use ordinary `AddSingleton` or `AddScoped` registrations.

Others use `TryAdd...`.

Some are registered as collections.

These patterns have different override semantics.

Therefore, do not assume that every internal service can be replaced safely or that every replacement preserves the intended security behavior.

## 10. Custom Login Authority

The login authority participates in deciding whether a login attempt is permitted.

UltimateAuth exposes:

```csharp
ILoginAuthority
```

The interface is:

```csharp
public interface ILoginAuthority
{
    LoginDecision Decide(LoginDecisionContext context);
}
```

An application can implement its own login decision logic.

For example:

```csharp
public sealed class ApplicationLoginAuthority : ILoginAuthority
{
    public LoginDecision Decide(LoginDecisionContext context)
    {
        // Evaluate application-specific login rules.
        // Return a valid LoginDecision.
        throw new NotImplementedException();
    }
}
```

The example illustrates the extension contract; it is not a usable implementation.

Register the implementation:

```csharp
builder.Services.AddScoped<ILoginAuthority, ApplicationLoginAuthority>();
builder.Services.AddUltimateAuthServer();
```

### Important Security Boundary

Replacing the login authority changes a security decision component.

The replacement must preserve required authentication checks and correctly handle all decision outcomes.

Do not replace the authority merely to add logging, notifications, or metrics.

Use lifecycle events for those purposes.

If the application only needs additional access rules, consider the policy system before replacing a core authority.

## 11. Authorities, Policies, and Invariants

UltimateAuth separates different responsibilities within its security architecture.

### Authorities

Authorities evaluate security decisions.

Examples include:

```csharp
IAuthAuthority
IAccessAuthority
ILoginAuthority
```

### Policies

Policies define application-specific rules used by the authorization system.

They should be the preferred extension mechanism when the requirement is to add or refine access rules.

### Invariants

Invariants enforce foundational security requirements.

The server registers invariants including:

```csharp
DeviceRequiredInvariant
ExpiredSessionInvariant
InvalidOrRevokedSessionInvariant
TenantResolvedInvariant
```

These are registered as a collection of `IAuthorityInvariant` implementations.

Unlike ordinary application policies, security invariants protect fundamental authentication requirements.

**Do not remove or bypass invariants to make a custom authentication flow succeed.**

For example, an expired or revoked session should not become valid merely because a custom access policy grants permission.

## 12. Custom Tenant Resolution

UltimateAuth supports route, header, and host-based tenant resolution.

These mechanisms are controlled through server options.

For example:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.MultiTenant.EnableHeader = true;
});
```

For applications with a different tenant identification strategy, UltimateAuth exposes:

```csharp
ITenantIdResolver
```

The server's default registration uses `TryAddSingleton`.

A custom resolver can therefore be registered before the server:

```csharp
builder.Services.AddSingleton<ITenantIdResolver, ApplicationTenantIdResolver>();
builder.Services.AddUltimateAuthServer();
```

`ApplicationTenantIdResolver` represents an application-defined implementation.

### When to Use a Custom Resolver

A custom tenant resolver may be appropriate when tenants are identified through:

- An application-specific host naming convention.
- A trusted gateway-provided tenant identifier.
- A custom routing structure.
- An existing tenant management system.

### Security Considerations

Tenant identification is not the same as tenant authorization.

The server must still verify that the authenticated user or application is allowed to access the resolved tenant.

Never trust arbitrary tenant identifiers supplied by clients without applying the required validation and isolation rules.

## 13. Custom Session and Device Resolution

UltimateAuth separates session identifier resolution from session validation.

For example:

```csharp
ISessionIdResolver
ISessionValidator
IDeviceResolver
```

These interfaces have different responsibilities.

| Component | Responsibility |
|---|---|
| `ISessionIdResolver` | Determine which session identifier is supplied |
| `ISessionValidator` | Validate the session |
| `IDeviceResolver` | Resolve device information |

UltimateAuth uses a unified surrogate resolution mechanism.

The effective authentication mode determines the primary surrogate, while the effective transport configuration determines how it is resolved.

Each surrogate is resolved exclusively from its configured cookie or request header. Alternative sources are not used as fallbacks.

Surrogate resolution extracts authentication data from a request. It does not establish authenticity or validity.

This separation keeps resolution consistent across authentication handlers, session context resolution, validation endpoints, and refresh flows.

### Custom Session Validator

```csharp
builder.Services.AddScoped<ISessionValidator, ApplicationSessionValidator>();
builder.Services.AddUltimateAuthServer();
```

A custom validator must preserve the relevant expiration, revocation, and security-state checks.

### Custom Device Resolver

```csharp
builder.Services.AddScoped<IDeviceResolver, ApplicationDeviceResolver>();
builder.Services.AddUltimateAuthServer();
```

Device resolution may affect session identification and security decisions.

Custom implementations should produce consistent, trustworthy device information.

Avoid replacing these services unless the application's requirements cannot be met through standard options.

## 14. Custom Stores

UltimateAuth separates domain behavior from persistence through store interfaces.

Examples include:

```csharp
ISessionStore
IRefreshTokenStore
IRoleStore
IUserRoleStore
```

Some stores are resolved through corresponding factory interfaces.

UltimateAuth provides persistence implementations in separate packages, including in-memory and Entity Framework Core implementations.

### Choosing a Store Implementation

Use in-memory implementations for suitable development, testing, or demonstration scenarios.

Use durable persistence for production authentication state that must survive process restarts or be shared across application instances.

### Custom Store Requirements

A custom store must preserve the semantics expected by the authentication services.

Depending on the store, these may include:

- Correct session expiration handling.
- Reliable revocation state.
- Refresh token consumption and replay protection.
- Consistent user and tenant scoping.
- Appropriate concurrency behavior.
- Atomic state transitions where required.
- Correct deletion and lifecycle behavior.

For example, refresh token rotation may depend on preventing two concurrent requests from successfully consuming the same token.

A store implementation that does not enforce the required concurrency semantics can undermine the security of the refresh flow.

### Store Registration

Custom store registration depends on the specific store interface and its factory.

Do not assume that replacing one store interface is sufficient when the runtime resolves stores through a factory.

Use the relevant domain package's documented registration pattern.

## 15. Authentication Lifecycle Events

UltimateAuth provides application-wide authentication event hooks through:

```csharp
UAuthEvents
```

These hooks allow applications to react to authentication lifecycle events without replacing the authentication flow.

The current event options expose:

```csharp
OnAnyEvent
OnUserLoggedIn
OnUserLoggedOut
```

### Login Event

The callback observes successful server-side issuance after the login atomic executor returns. A surrounding transaction may still be pending. Credential previews, continuation results, and failed logins do not publish. HTTP credential writing and client storage occur separately.

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Events.OnUserLoggedIn = context =>
    {
        // Record a successful login.
        return Task.CompletedTask;
    };
});
```

### Logout Event

The callback observes completion of an explicit logout command with validated proof. PureOpaque and Hybrid use session-lineage logout. SemiHybrid uses the validated session or refresh-bound lineage. PureJwt uses the validated refresh family. The event's `SubjectUserKey` comes from that binding.

A command may complete after another request has already applied its effect. The event counts completed commands and does not establish a new state transition. A later logout with invalid proof does not publish. Cookie clearing alone does not publish. Logout does not immediately invalidate every previously issued stateless access token. Bulk and device logout routes, administrative revocation, and automatic invalidation publish no explicit logout event.

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Events.OnUserLoggedOut = context =>
    {
        // Record a logout event.
        return Task.CompletedTask;
    };
});
```

### Global Event Hook

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Events.OnAnyEvent = context =>
    {
        // Process an authentication event.
        return Task.CompletedTask;
    };
});
```

The global hook receives an `IAuthEventContext`. All observers of an occurrence receive the same context and can read its ID and UTC timestamp through `Metadata`.

### Generic Options subscriptions

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Events.On<UserLoggedInContext>(context =>
    {
        Console.WriteLine("Server login issuance completed.");
        return Task.CompletedTask;
    });
    options.Events.On<UserLoggedInContext>((context, cancellationToken) =>
    {
        Console.WriteLine("Observed login in {0} mode.", context.EffectiveMode);
        return Task.CompletedTask;
    });
});
```

Each registration appends an observer for the exact concrete event type. Interface and abstract type registrations are rejected. Use `OnAnyEvent` for catch-all Options delivery.

### Dependency-injected observers

Register handlers through the UltimateAuth extensions in `CodeBeam.UltimateAuth.Server.Extensions`.

```csharp
builder.Services.AddScoped<SecurityActivity>();
builder.Services.AddUAuthEventHandler<UserLoggedInContext, LoginObserver>();
builder.Services.AddUAuthEventHandler<SecurityCollector>();
```

```csharp
using CodeBeam.UltimateAuth.Core.Events;
using Microsoft.Extensions.Logging;

public sealed class LoginObserver(SecurityActivity activity)
    : IUAuthEventHandler<UserLoggedInContext>
{
    public Task HandleAsync(UserLoggedInContext context, CancellationToken cancellationToken)
        => activity.RecordLoginAsync(context);
}

public sealed class SecurityCollector(ILogger<SecurityCollector> logger) : IUAuthEventHandler
{
    public Task HandleAsync(IAuthEventContext context, CancellationToken cancellationToken)
    {
        logger.LogInformation("Observed server event {EventType}", context.GetType().Name);
        return Task.CompletedTask;
    }
}

public sealed class SecurityActivity(ILogger<SecurityActivity> logger)
{
    public Task RecordLoginAsync(UserLoggedInContext context)
    {
        logger.LogInformation("Server login issuance completed in {Mode} mode", context.EffectiveMode);
        return Task.CompletedTask;
    }
}
```

The helpers register scoped handlers in the live operation scope. A repeated event and implementation pair is ignored. Registering an implementation both for a concrete event and as a catch-all creates two independent subscriptions. Direct registrations of the observer interface through the DI container are not discovered by the event infrastructure.

### Configuration and delivery

Configure subscriptions globally through `AddUltimateAuthServer`. The server freezes the global subscription snapshot at the first dispatcher resolution. Later Options changes and callbacks assigned through `ConfigureMode` do not affect dispatch. The scoped dispatcher resolves each matching DI handler individually.

Each occurrence is delivered sequentially in this order:

1. `OnAnyEvent`.
2. The matching named callback.
3. Generic Options callbacks for the exact event type.
4. Typed DI handlers for the exact event type.
5. Catch-all DI handlers.

Registration order is preserved within each category. Each multicast entry is awaited separately. Activation failures, invocation failures, and canceled observer tasks are isolated and reported without logging event payloads or exceptions. The remaining observers still run.

Observers are awaited on the operation path and slow observers can increase response latency. The observer token is `CancellationToken.None` because delivery follows the authentication operation's success boundary. There is no execution timeout. A handler must return before its operation scope can finish. An observer can call back into UltimateAuth, but nested event delivery is suppressed in the same active async flow. The nested operation itself follows its normal rules.

Delivery is best-effort and in-process. The event can be observed before an enclosing transaction commits. The dispatcher does not persist events or retry delivery.

### Session and device management events

| Event | Observation |
| --- | --- |
| `SessionRevokedContext` | An explicit individual-session management operation recorded the session's first revocation marker through a version-checked write. An expired session can still acquire that marker. Repeating the operation on a marked session does not publish another event. |
| `SessionChainRevocationCompletedContext` | An authorized command to revoke one chain and cascade to its sessions returned successfully. A repeated command can produce another completion even when the state was already revoked. |
| `DeviceSessionRevocationCompletedContext` | An authorized device logout command targeting one selected chain returned successfully. It can revoke sessions on that chain and detach the active session. It can also complete with no changes. The chain remains eligible for reuse under existing policy. |

The subject is the owner of the session or chain in the resolved tenant. Administrative calls report the affected account. These events omit actor, session, chain, device, and token identifiers. Treat the tenant and subject keys as sensitive.

Each covered command produces at most one occurrence. Bulk all/other operations, root revocation, implicit session cleanup, and credential or account invalidation have no event in this catalog. Explicit current logout retains its existing `UserLoggedOutContext` behavior. Refresh reuse mitigation remains independently described by `RefreshTokenReuseDetectedContext` and can revoke refresh credentials without terminating a session.

These events apply where the selected operation has a stored session or chain, including session-backed PureOpaque, Hybrid, and SemiHybrid flows. Session-free PureJwt operations do not produce session events. Stateless access tokens can remain valid until expiration under the configured validation policy. Device logout does not block the device from authenticating again.

Use either subscription form with the normal server configuration:

```csharp
options.Events.On<SessionChainRevocationCompletedContext>(
    context => Task.CompletedTask);

builder.Services.AddUAuthEventHandler<
    DeviceSessionRevocationCompletedContext, DeviceLogoutObserver>();
```

`DeviceLogoutObserver` implements `IUAuthEventHandler<DeviceSessionRevocationCompletedContext>`. These events use the delivery rules above, including synchronous observer latency, failure isolation, and best-effort observation before any enclosing transaction is known to have committed.

### Password and credential lifecycle events

| Event | Observation |
| --- | --- |
| `PasswordChangedContext` | An explicit self-service or administrative password replacement completed, including the configured authentication invalidation. The observation describes the workflow and gives no guarantee that the plaintext differs. |
| `PasswordResetCompletedContext` | Proof-based password recovery completed, including password replacement, reset proof consumption, password factor recovery, and configured authentication invalidation. Both anonymous and authorized administrative proof-based completion use this event. |
| `CredentialAddedContext` | An explicit credential management command added a credential to an existing account. The reference service currently adds passwords. |
| `CredentialRemovedContext` | An explicit credential management command soft-deleted a previously nondeleted credential using its expected version. Repeated deletion, revocation, restoration, and physical purge produce no removal event. |

The events carry occurrence metadata, the resolved tenant, and the verified credential owner. The two generic credential events also include `CredentialType`. The owner is the subject, including when an administrator initiates the operation or reset proof establishes the target. The events omit actor and credential identifiers, login identifiers, credential secrets, reset proofs, raw claims, and full credential records. Treat tenant and subject keys as sensitive.

The service publishes one event for each qualifying operation. Password change and reset replace an existing credential and do not publish generic addition or removal. Reset initiation, rejected proofs, account provisioning, automatic password rehashing, and account-driven credential cleanup have no event in this catalog. Related session and token invalidation follows existing policy and does not expand the session management event catalog.

These credential management events apply across authentication modes. A stateless JWT may remain valid until expiration depending on validation policy. Publication follows the complete application operation. A failed invalidation can leave an earlier mutation in split-context deployments without producing a normal completion event. An application-owned enclosing transaction may still roll back after observation.

```csharp
options.Events.On<PasswordChangedContext>(context => Task.CompletedTask);

builder.Services.AddUAuthEventHandler<
    PasswordResetCompletedContext, PasswordResetObserver>();
```

`PasswordResetObserver` implements `IUAuthEventHandler<PasswordResetCompletedContext>`. The shared dispatcher isolates observer failures and delivers in-process on a best-effort basis. Awaited observers can add request latency, including on a successful anonymous reset. Reset initiation's generic public response and lack of lifecycle observations remain in place.

### Account lifecycle events

| Event | Observation |
| --- | --- |
| `AccountCreatedContext` | The account creation workflow completed, including the initial profile, identifiers, and configured provisioning integrations. |
| `AccountDisabledContext` | An explicit status change wrote `UserStatus.Disabled` to the account. |
| `AccountEnabledContext` | An explicit status change moved the account from `Disabled` to `Active`. Other status changes have no event in this catalog. |
| `AccountDeletedContext` | Self-service or administrative soft deletion completed, including configured integrations and the root and refresh-token revocation calls. Repeated deletion is silent. |
| `AccountRestoredContext` | Removal of the soft-deletion marker and configured restore integrations completed. The account retains its stored status. This event does not imply restored credentials or revived sessions. |
| `AccountPurgedContext` | The authorized, version-checked permanent purge of a previously soft-deleted account completed, including the configured cleanup. |

Each event includes occurrence metadata, the resolved tenant, and the affected account's user key. An initiating administrator is a separate actor and is omitted from the event. The events exclude profiles, login identifiers, credentials, tokens, and authentication data. Treat tenant and subject keys as sensitive. Applications that record the purge event may retain those keys after the account itself is physically removed.

Status events describe persisted status changes. Authentication lockout and unlock use their own events. Status updates retain existing mode-specific checks and do not independently revoke sessions or refresh tokens. Account creation, soft deletion, restoration, and purge each produce one account event after the applicable workflow returns. Their nested credential and session cleanup has no separate observation in the credential and session management event catalogs.

Use the generic Options or DI registration:

```csharp
options.Events.On<AccountDisabledContext>(context => Task.CompletedTask);

builder.Services.AddUAuthEventHandler<AccountDeletedContext, AccountDeletionObserver>();
```

`AccountDeletionObserver` implements `IUAuthEventHandler<AccountDeletedContext>`. Delivery is awaited, in-process, and best-effort. Observers may add response latency and observer failures are isolated. Rejected operations, no-ops, and failed lifecycle integrations produce no account event. An earlier write may survive a later failure in a split-context deployment. Publication can also precede the commit of an application-owned transaction. Stateless JWTs may remain valid until expiration under the configured validation policy.

### Appropriate Event Uses

Lifecycle events are suitable for:

- Best-effort activity records.
- Application metrics.
- Monitoring.
- Notifications.
- Lightweight post-operation integration.

They should not be used to implement critical authentication checks.

### Events Are Not Decision Hooks

Callbacks are best-effort, in-process observers. Select the fields you need for logs or notifications. The login and logout contexts omit session credentials and device details. Treat the remaining tenant and user identifiers as sensitive. Use `SubjectUserKey` for the user authenticated by login. Logout provides `SubjectUserKey` from validated session or refresh proof. The token owner does not independently identify the presenter.

For example, `OnUserLoggedIn` is not the place to decide whether the login should have been permitted.

Use an appropriate authority or policy for security decisions.

### Avoid Complex Work Inside Events

Long-running or failure-prone external operations should generally be delegated to a reliable application service or message-processing mechanism.

Do not make critical authentication behavior depend on an unreliable external notification system.

## 16. Custom JWT Signing Keys

UltimateAuth exposes:

```csharp
IJwtSigningKeyProvider
```

The server registers a development signing key provider as its default implementation.

Production applications should supply an appropriate signing key strategy.

For example:

```csharp
builder.Services.AddSingleton<IJwtSigningKeyProvider, ApplicationJwtSigningKeyProvider>();
builder.Services.AddUltimateAuthServer();
```

`ApplicationJwtSigningKeyProvider` is an implementation supplied by the application.

A production implementation should use appropriately protected signing keys and support the application's operational requirements.

### Signing Key Responsibilities

Consider:

- Key confidentiality.
- Key rotation.
- Key identification.
- Consistent validation across resource servers.
- Secure key storage.
- Recovery and deployment procedures.

Do not use development signing keys as a production security strategy.

## 17. Endpoint Customization

UltimateAuth provides an advanced endpoint configuration hook:

```csharp
options.OnConfigureEndpoints
```

The hook receives:

```csharp
IEndpointRouteBuilder
```

For example:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.OnConfigureEndpoints = endpoints =>
    {
        // Apply supported application-specific
        // endpoint configuration here.
    };
});
```

The hook is invoked after UltimateAuth registers its default endpoints.

It can support advanced endpoint integration, but it should not be used to remove, remap, or weaken the security requirements of UltimateAuth endpoints.

### Prefer Endpoint Options First

For ordinary endpoint configuration, use:

```csharp
options.Endpoints
```

For example:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Endpoints.Authentication = true;
    options.Endpoints.Credentials = true;
    options.Endpoints.Authorization = true;
});
```

The advanced endpoint hook is intended for cases that cannot be addressed through the supported endpoint options.

## 18. Configuration Sources and Precedence

UltimateAuth integrates with the standard ASP.NET Core configuration system.

For the server, the configuration section is:

```text
UltimateAuth:Server
```

For the client:

```text
UltimateAuth:Client
```

For Resource APIs:

```text
UltimateAuth:ResourceApi
```

### Registration Order

The standard server registration applies:

1. Option type defaults.
2. The `AddUltimateAuthServer()` configuration delegate.
3. Values bound from `UltimateAuth:Server`.
4. Post-configuration processing.
5. Registered options validation.

For example:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Login.MaxFailedAttempts = 5;
});
```

With:

```json
{
  "UltimateAuth": {
    "Server": {
      "Login": {
        "MaxFailedAttempts": 3
      }
    }
  }
}
```

The effective configured value is `3`.

The configuration binding occurs after the registration delegate.

### Environment Variables

ASP.NET Core supports hierarchical configuration keys through double underscores.

For example:

```text
UltimateAuth__Server__Login__MaxFailedAttempts=3
```

This corresponds to:

```text
UltimateAuth:Server:Login:MaxFailedAttempts
```

Environment-specific configuration can therefore override values without requiring changes to application code.

### Environment-Specific Files

Standard ASP.NET Core applications commonly use:

```text
appsettings.json
appsettings.Development.json
appsettings.Staging.json
appsettings.Production.json
```

The active environment determines which environment-specific file is loaded.

For example:

```text
ASPNETCORE_ENVIRONMENT=Production
```

The final value depends on the configured ASP.NET Core configuration providers and their precedence.

### Configuration Binding Does Not Replace Mode Resolution

A value supplied through `appsettings.json` becomes part of the configured options.

It may still be replaced later when UltimateAuth applies mode defaults.

For settings explicitly controlled by mode templates, use `ConfigureMode()` when the desired behavior must apply to a specific mode.

## 19. Startup Validation and Runtime Safety

UltimateAuth validates server options through registered `IValidateOptions<UAuthServerOptions>` implementations.

The server uses:

```csharp
ValidateOnStart()
```

This allows many invalid configurations to fail during application startup.

Examples include:

- Invalid endpoint base paths.
- Invalid or unsupported allowed modes.
- Invalid session lifetimes.
- Incompatible token and session lifetime constraints.
- Invalid login settings.
- Invalid tenant configuration.
- Invalid pagination settings.

### Validation Has Boundaries

Startup validation applies to the configured options according to the registered validators.

It does not automatically prove that every custom dependency injection replacement is safe.

It also does not guarantee that every mode-specific override has been validated against all possible security invariants.

Custom implementations must preserve the relevant contracts and security requirements.

### Recommended Validation Strategy

For advanced configurations:

1. Verify that the application starts successfully.
2. Test each enabled authentication mode.
3. Test login, refresh, validation, and logout.
4. Test session expiration and revocation.
5. Test tenant isolation.
6. Test authorization denial paths.
7. Test concurrent refresh requests where applicable.
8. Verify that effective options contain the intended values.

These checks are especially important when customizing authorities, validators, stores, or authentication mode behavior.

## 20. Common Configuration Mistakes

### Configuring Core Options Separately from Server Options

When using `AddUltimateAuthServer()`, configure Core-defined behavior through `UAuthServerOptions`.

Do not expect a separate `UAuthOptions` configuration to override the server's composed options.

### Assuming Global Values Always Survive Mode Defaults

Mode templates can overwrite values such as access token lifetime.

Use `ConfigureMode()` for explicit mode-specific customization.

### Treating AllowedModes as Mode Selection

`AllowedModes` restricts permitted modes.

It does not replace `IEffectiveAuthModeResolver`.

### Configuring incompatible authentication components

Supporting all four authentication modes does not mean that every issued token can be accepted by every Resource API configuration.

Ensure that the issuing server, Resource API, cryptographic settings, and surrogate transport configuration are compatible.

Mode changes should be applied as coordinated configuration changes.

Existing tokens are not automatically converted to the new authentication mode.

### Replacing Security Components Unnecessarily

Replacing a validator or authority can change fundamental authentication behavior.

Prefer options and policies when they satisfy the requirement.

### Assuming Every DI Service Is Replaceable

Different services use different registration patterns.

Review the actual registration behavior before replacing a service.

### Using Events for Authorization Decisions

Lifecycle events are for post-operation reactions.

Use authorities and policies for decisions.

### Ignoring Store Concurrency

Authentication stores must preserve the required consistency and atomicity semantics.

This is particularly important for refresh token rotation and revocation.

### Assuming Runtime Overrides Receive Full Startup Validation

Mode-specific overrides are applied during effective-options construction.

Validate their results through tests and appropriate application safeguards.

## 21. Advanced Configuration Reference

| Mechanism | API / Type | Purpose |
|---|---|---|
| Server configuration | `UAuthServerOptions` | Base server settings |
| Mode customization | `ConfigureMode()` | Apply mode-specific overrides |
| Effective configuration | `IEffectiveServerOptionsProvider` | Resolve effective server settings |
| Effective result | `EffectiveUAuthServerOptions` | Resolved mode and options |
| Mode selection | `IEffectiveAuthModeResolver` | Resolve mode from application profile |
| Login decisions | `ILoginAuthority` | Evaluate login decisions |
| Authentication authority | `IAuthAuthority` | Authentication security decisions |
| Access authority | `IAccessAuthority` | Access decisions |
| Tenant identification | `ITenantIdResolver` | Resolve tenant identifiers |
| Session validation | `ISessionValidator` | Validate sessions |
| Session identification | `ISessionIdResolver` | Resolve session identifiers |
| Surrogate resolution | `ISurrogateResolver` | Resolve incoming authentication surrogates |
| Device identification | `IDeviceResolver` | Resolve device information |
| Signing keys | `IJwtSigningKeyProvider` | Supply JWT signing keys |
| Lifecycle events | `UAuthEvents` | Observe completed authentication operations |
| Endpoint customization | `OnConfigureEndpoints` | Advanced endpoint configuration |
| Session persistence | `ISessionStore` | Session storage |
| Refresh persistence | `IRefreshTokenStore` | Refresh token storage |

## 22. Recommended Extension Strategy

When an application requires customization, follow this order:

1. **Use existing options.** Prefer supported configuration properties.
2. **Use mode overrides.** Apply `ConfigureMode()` when behavior must differ by authentication mode.
3. **Use application policies.** Extend authorization rules without replacing the authorization pipeline.
4. **Use lifecycle events.** Implement logging, monitoring, and notifications without changing authentication decisions.
5. **Use focused resolvers or providers.** Customize tenant identification, signing keys, or other specific infrastructure concerns.
6. **Replace authorities, validators, or stores only when necessary.** Preserve all relevant security invariants and verify the implementation through tests.

The objective is not to replace as much of UltimateAuth as possible.

It is to customize the smallest component necessary while retaining the guarantees of the surrounding system.

## Next Steps

- [Configuration Overview](/docs/configuration/overview) — Understand registration, configuration sources, and architecture.
- [Server Options](/docs/configuration/server-options) — Configure authentication and server security behavior.
- [Client Options](/docs/configuration/client-options) — Configure SDK flows and client behavior.
- [Authentication Modes](/docs/fundamentals/auth-modes) — Understand supported authentication modes.
- [Authorization](/docs/client-sdk/authorization) — Use the client authorization API.
- [Session Management](/docs/client-sdk/session-management) — Manage sessions and revocation.
