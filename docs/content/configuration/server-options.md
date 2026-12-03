---
title: Server Options
order: 2
group: configuration
---

# Server Options

`UAuthServerOptions` is the primary configuration surface for UltimateAuth Server.

It controls authentication behavior, session lifecycles, token issuance, credential security, tenant resolution, endpoint exposure, and integration with UAuthHub.

UltimateAuth composes its Core-defined options directly into `UAuthServerOptions`. When using UltimateAuth Server, you configure both shared authentication behavior and server-specific features through the same options object.

This guide covers the available configuration groups, their defaults, practical examples, and the distinction between configured and effective runtime behavior.

Built-in HTTP throttling is configured through `options.RateLimiting`. See [Rate Limiting](/docs/security/rate-limiting) for defaults, middleware ownership, proxy configuration and native-policy integration.

Expensive password hashing operations are protected by `options.ConcurrencyLimiting`, which provides global and workload-specific concurrency budgets. See [Concurrency Limiting](/docs/security/concurrency-limiting) for defaults, queue behavior, timeouts, and configuration.

## 1. Register UltimateAuth Server

Configure the server through `AddUltimateAuthServer()`:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Login.MaxFailedAttempts = 5;
    options.Session.Lifetime = TimeSpan.FromDays(7);
    options.Token.AccessTokenLifetime = TimeSpan.FromMinutes(10);
});
```

The configuration delegate receives:

```csharp
UAuthServerOptions
```

The server registration also supports an optional policy configuration delegate.

```csharp
builder.Services.AddUltimateAuthServer(
    configure: options =>
    {
        options.Login.MaxFailedAttempts = 5;
    },
    configurePolicies: policies =>
    {
        // Register application access policies.
    });
```

The server automatically registers its Core infrastructure. You do not need to call `AddUltimateAuth()` separately.

### Configuration from appsettings.json

UltimateAuth Server binds the configuration section:

```text
UltimateAuth:Server
```

For example:

```json
{
  "UltimateAuth": {
    "Server": {
      "Login": {
        "MaxFailedAttempts": 5,
        "LockoutDuration": "00:15:00"
      },
      "Session": {
        "Lifetime": "7.00:00:00"
      },
      "Token": {
        "AccessTokenLifetime": "00:10:00"
      }
    }
  }
}
```

ASP.NET Core represents `TimeSpan` values using strings such as `00:15:00` for fifteen minutes and `7.00:00:00` for seven days.

The configuration section is bound after the registration delegate, so configuration provider values take precedence for matching properties.

For configuration source ordering and environment-specific overrides, see [Configuration Overview](/docs/configuration/configuration).

## 2. Server Options Architecture

`UAuthServerOptions` is the primary configuration entry point for UltimateAuth Server.

It composes authentication configuration into logical groups according to their responsibilities.

| Configuration group | Responsibility |
|---|---|
| `AuthMode` | Explicit authentication mode selection |
| `ApplicationProfileModes` | Application-profile-specific mode selection |
| `AllowedModes` | Restrict permitted authentication modes |
| `Session` | Session lifecycle and security policies |
| `Token` | Credential lifetimes and token configuration |
| `Validation` | Authentication validation requirements |
| `Login` | Login and lockout behavior |
| `Pkce` | PKCE flow configuration |
| `DeviceLimits` | Active-device admission limits |
| `GrantDelivery` | Authentication credential delivery |
| `SessionResolution` | Incoming session credential resolution |
| `Cookie` | Cookie configuration |
| `Endpoints` | Endpoint exposure and configuration |
| `MultiTenant` | Tenant resolution |
| `Events` | Authentication lifecycle callbacks |

Configure these groups through the server's registration API.

UltimateAuth resolves the effective configuration according to the application profile, authentication mode and applicable mode-specific overrides.

Server configuration and client configuration remain separate responsibilities.

See [Advanced Configuration](/docs/configuration/advanced-configuration) for effective-options resolution.

## 3. Login Options

`options.Login` controls login attempt limits, lockout behavior, and related security settings.

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Login.MaxFailedAttempts = 5;
    options.Login.LockoutDuration = TimeSpan.FromMinutes(15);
    options.Login.FailureWindow = TimeSpan.FromMinutes(15);
    options.Login.ExtendLockOnFailure = false;
});
```

### Available Properties

| Property | Default | Description |
|---|---|---|
| `MaxFailedAttempts` | `10` | Failed login threshold; `0` disables lockout |
| `LockoutDuration` | 15 minutes | Lockout duration |
| `FailureWindow` | 15 minutes | Window for counting failed attempts |
| `ExtendLockOnFailure` | `false` | Extend lockout when another attempt fails during lockout |
| `IncludeFailureDetails` | `false` | Include detailed authentication failure information |
| `TryLoginDuration` | 180 seconds | Duration associated with the try-login flow |

### Example: Restrict Login Failure Details

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Login.IncludeFailureDetails = false;
});
```

This setting is useful when an application does not want to expose detailed lockout information to callers.

### Important

Lockout configuration is not equivalent to complete network-level rate limiting.

Production deployments should also consider infrastructure protections against abusive traffic and distributed login attempts.

## 4. Session Options

`options.Session` controls session expiration, sliding behavior, and session-chain limits.

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Session.SlidingExpiration = true;
    options.Session.IdleTimeout = TimeSpan.FromDays(3);
    options.Session.MaxLifetime = TimeSpan.FromDays(30);
});
```

### Session Lifetime Properties

| Property | Default | Description |
|---|---|---|
| `MaxLifetime` | `null` | Optional absolute lifetime limit |
| `SlidingExpiration` | `true` | Allow eligible activity or refresh operations to extend expiration |
| `IdleTimeout` | `null` | Optional inactivity timeout |
| `TouchInterval` | 5 minutes | Minimum interval between last-seen updates |

These settings have different purposes.

`MaxLifetime` establishes an optional hard boundary that cannot be extended indefinitely.

`IdleTimeout` limits how long a session can remain inactive.

`TouchInterval` reduces unnecessary persistence operations caused by frequent activity updates.

### Session-Chain Properties

| Property | Default | Description |
|---|---|---|
| `MaxSessionsPerChain` | `100` | Session-chain rotation limit |
| `DeviceMismatchBehavior` | `Reject` | Reserved device mismatch behavior |

### Enforced Device Limits

Active-device admission limits are configured separately from `options.Session`:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.DeviceLimits.MaxDevices = 3;
    options.DeviceLimits.TypeLimits["web"] = 2;
    options.DeviceLimits.Behavior = DeviceLimitBehavior.RejectNewLogin;
});
```

| Property | Default | Description |
|---|---|---|
| `DeviceLimits.MaxDevices` | `null` | Optional maximum distinct active device IDs per user and tenant |
| `DeviceLimits.TypeLimits` | Empty | Optional per-type limits (case-insensitive keys) |
| `DeviceLimits.Behavior` | `RejectNewLogin` | Reject a new device or revoke oldest eligible active device(s) |

The feature is disabled until one or more quotas are configured.

Multiple active chains sharing the same `DeviceId` count as one device.

Built-in browser clients are classified as `web`, regardless of operating system.

`DeviceLimits` is the supported active-device enforcement mechanism. Reserved `Session.MaxChainsPerUser`, `MaxChainsPerPlatform`, and category-based chain settings do not enforce these quotas.

See [Device Limits](/docs/sessions-devices/device-limits) for admission, eviction, persistence, and migration behavior.

### Mode-Specific Session Defaults

Session settings can also be affected by authentication mode defaults.

For example, `PureOpaque` supplies a longer idle timeout and touch interval when those values have not been configured.

See [Advanced Configuration](/docs/configuration/advanced-configuration) for the effective-options resolution order.

## 5. Token Options

`options.Token` configures authentication credential lifetimes and token-related behavior.

UltimateAuth determines which credential types are issued according to the effective authentication mode.

Applications do not need to enable JWT or opaque credential issuance independently.

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Token.SessionIdLifetime = TimeSpan.FromDays(7);
    options.Token.AccessTokenLifetime = TimeSpan.FromMinutes(10);
    options.Token.RefreshTokenLifetime = TimeSpan.FromDays(7);

    options.Token.Issuer = "MyApplication";
    options.Token.Audience = "MyApplicationApi";
});
```

### Available Properties

| Property | Default | Description |
|---|---|---|
| `SessionIdLifetime` | 7 days | Lifetime of the session identifier |
| `AccessTokenLifetime` | 10 minutes | Access-token lifetime |
| `RefreshTokenLifetime` | 7 days | Refresh-token lifetime |
| `IssueRefreshToken` | `true` | Enable refresh-token issuance where supported |
| `OpaqueIdBytes` | `32` | Random byte length used for opaque identifiers |
| `RefreshTokenConcurrentRequestWindow` | 2 seconds | Concurrent duplicate refresh classification window |
| `Issuer` | `UAuth` | JWT issuer |
| `Audience` | `UAuthClient` | JWT audience |
| `KeyId` | `null` | Optional signing key identifier |

### Mode-specific applicability

Not every token option applies to every authentication mode.

For example:

- PureOpaque uses `SessionIdLifetime` but does not issue access or refresh tokens.
- Hybrid maintains authoritative session state together with a separate token lifecycle.
- SemiHybrid uses JWT access tokens associated with server-managed session lineage.
- PureJwt uses JWT access tokens without authentication sessions.

Configuring a credential lifetime does not enable a credential type that is unsupported by the effective mode.

### Session identifiers and credentials

The purpose of a session identifier depends on the authentication mode.

In PureOpaque and Hybrid, the session identifier is an opaque authentication credential.

In SemiHybrid, the session identifier represents session lineage metadata.

A metadata-only session identifier must never be accepted as an opaque authentication credential.

### Refresh Token Concurrency Window

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Token.RefreshTokenConcurrentRequestWindow = TimeSpan.FromSeconds(2);
});
```

This option distinguishes likely concurrent refresh requests from later token reuse.

A consumed refresh token cannot be successfully rotated again.

The concurrency window affects replay classification, not token validity.

See [Refresh Flow](/docs/auth-flows/refresh-flow)
and [Refresh Rotation](/docs/security/refresh-rotation).

### Mode-specific token configuration

Token lifetimes can be configured globally or overridden for a particular authentication mode.

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Token.AccessTokenLifetime = TimeSpan.FromMinutes(10);

    options.ConfigureMode(UAuthMode.SemiHybrid, mode =>
    {
        mode.Token.AccessTokenLifetime = TimeSpan.FromMinutes(5);
    });
});
```

Mode-specific overrides are useful when a server supports multiple authentication modes.

## 6. PKCE Options

`options.Pkce` configures the lifetime of PKCE authorization codes.

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Pkce.AuthorizationCodeLifetimeSeconds = 120;
});
```

| Property | Default | Description |
|---|---|---|
| `AuthorizationCodeLifetimeSeconds` | `120` | Lifetime of a PKCE authorization code |

PKCE is particularly important for browser-based clients such as Blazor WebAssembly.

A shorter authorization code lifetime reduces the period during which an intercepted or exposed code could potentially be used.

However, the value must remain long enough for legitimate authorization exchanges to complete.

The server's PKCE configuration is separate from the client's PKCE flow settings.

## 7. Authentication Modes

UltimateAuth supports authentication mode resolution based on the application profile.

The server exposes:

```csharp
options.AllowedModes
```

This property restricts the modes the server is permitted to use.

### Restrict Allowed Modes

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

`AllowedModes` is a restriction, not a mode selector.

The effective mode is resolved by `IEffectiveAuthModeResolver`.


### Default Mode Resolution

UltimateAuth resolves the effective authentication mode using the application profile unless the server explicitly configures `AuthMode` or `ApplicationProfileModes`.

| Application Profile | Default Mode |
|---|---|
| BlazorServer | PureOpaque |
| WebServer | Hybrid |
| BlazorWasm | Hybrid |
| Maui | Hybrid |
| UAuthHub | Hybrid |
| Api | Hybrid |
| ResourceApi | Hybrid |

The server controls the effective authentication mode. Application profile metadata is not an authorization boundary.

`AuthMode` forces a single mode for the server, while `ApplicationProfileModes` provides explicit profile-specific mappings. These configuration mechanisms cannot be combined.

`AllowedModes` restricts permitted modes but does not select a mode.

### Application-profile-specific modes

An authentication mode can be selected globally:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.AuthMode = UAuthMode.Hybrid;
});
```

Alternatively, authentication modes can be selected for individual application profiles:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.ApplicationProfileModes[ApplicationProfile.BlazorServer] = UAuthMode.PureOpaque;
    options.ApplicationProfileModes[ApplicationProfile.BlazorWasm] = UAuthMode.SemiHybrid;
    options.ApplicationProfileModes[ApplicationProfile.Maui] = UAuthMode.Hybrid;
});
```

`AuthMode` and `ApplicationProfileModes` are alternative explicit mode-selection mechanisms.

Do not configure both simultaneously.

`AllowedModes` restricts which modes are permitted. It does not select the effective authentication mode.

When no explicit selection is provided, UltimateAuth uses its application-profile-aware defaults.

Hybrid is the general-purpose default for most application profiles, while Blazor Server defaults to PureOpaque.

See [Authentication Modes](/docs/fundamentals/auth-modes) for selection guidance and mode transition considerations.

### Explicit PureJwt Configuration

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.AuthMode = UAuthMode.PureJwt;

    options.Token.Issuer = "https://auth.example.com";
    options.Token.Audience = "products-api";

    options.Cryptography.JwtSigningKey = builder.Configuration["UltimateAuth:JwtSigningKey"];
});
```

The JWT signing key must be a Base64-encoded cryptographic key containing at least 32 bytes of key material.

Use a cryptographically secure, independently generated key in production. Do not reuse the JWT signing key as the token-hashing key.

PureJwt does not create authentication sessions, but refresh-token persistence is still required.

### Configure Mode-Specific Behavior

Use `ConfigureMode()` for behavior that should differ by mode.

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.ConfigureMode(UAuthMode.PureOpaque, mode =>
    {
        mode.Session.IdleTimeout = TimeSpan.FromDays(7);
    });

    options.ConfigureMode(UAuthMode.Hybrid, mode =>
    {
        mode.Token.AccessTokenLifetime = TimeSpan.FromMinutes(5);
    });
});
```

The mode override runs after the built-in mode defaults.

See [Advanced Configuration](/docs/configuration/advanced-configuration) for details.


## 7/A. Validation Options

`options.Validation` configures authentication validation requirements for applicable UltimateAuth server operations.

The available requirements are:

| Requirement | Description |
|---|---|
| `Standard` | Normal authentication guarantees of the effective mode |
| `HubValidated` | Authoritative validation of the associated session |

### Default validation requirement

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.AuthMode = UAuthMode.SemiHybrid;

    options.Validation.Default = UAuthValidationRequirement.Standard;
});
```

Standard is the default configured requirement.

Individual UltimateAuth operations may require stronger validation according to their security classification.

### Endpoint-specific validation

Validation requirements can be customized for supported UltimateAuth endpoints:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Validation.Endpoints[UAuthEndpoint.GetMyIdentifiers] = UAuthValidationRequirement.HubValidated;
});
```

Endpoint-specific configuration cannot weaken mandatory framework security requirements.

The effective requirement considers the endpoint classification, configured default, explicit requirements, and applicable framework-enforced minimums.

Authentication flows such as login, refresh and credential recovery retain their own security requirements.

### Application-defined endpoints

Custom ASP.NET Core endpoints can explicitly require authoritative validation:

```csharp
app.MapPost("/api/security/settings", UpdateSecuritySettings)
    .RequireUAuthHubValidation();
```

Controller actions can use `UAuthHubValidated` together with the applicable authorization requirement.

Server validation options for built-in UltimateAuth operations should not be interpreted as automatically applying the same requirement to every custom endpoint.

### Resource API validation

Resource APIs configure their own default validation requirement through:

```csharp
options.Auth.Validation.Default = UAuthValidationRequirement.HubValidated;
```

This is particularly useful for SemiHybrid Resource APIs that require authoritative session validation by default.

PureJwt cannot satisfy a HubValidated requirement because it has no associated authentication session.

See [Request Lifecycle](/docs/fundamentals/request-lifecycle) for validation behavior.

## 8. Endpoint Options

`options.Endpoints` controls endpoint paths, feature groups, and individual action restrictions.

### Base Path

The default server endpoint base path is:

```text
/auth
```

Configure it through:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Endpoints.BasePath = "/auth";
});
```

Changing the base path can help avoid route conflicts when integrating UltimateAuth into an existing application.

The client must use compatible endpoint paths.

### Endpoint Groups

| Property | Default | Purpose |
|---|---|---|
| `Authentication` | `true` | Authentication endpoints |
| `Pkce` | `true` | PKCE endpoints |
| `Session` | `true` | Session management endpoints |
| `UserLifecycle` | `true` | User lifecycle endpoints |
| `UserProfile` | `true` | User profile endpoints |
| `UserIdentifier` | `true` | Identifier management endpoints |
| `Credentials` | `true` | Credential management endpoints |
| `Authorization` | `true` | Authorization endpoints |

For example:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Endpoints.Authentication = true;
    options.Endpoints.Session = true;
    options.Endpoints.Authorization = false;
});
```

Disabling an endpoint group controls endpoint exposure. It does not automatically remove the underlying domain services or invalidate previously issued credentials.

### Disable Individual Actions

`DisabledActions` is a collection of action identifiers:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Endpoints.DisabledActions.Add("users.create.anonymous");
});
```

The string must match the action identifier used by the server's endpoint registration and action policy.

Do not pass a C# constant name as a string unless that exact text is also the registered action value.

For example, these are not necessarily equivalent:

```csharp
"UAuthActions.Users.Create.Anonymous"
```

and:

```csharp
"users.create.anonymous"
```

Use the actual action value defined by the corresponding `UAuthActions` constant.

### Endpoint Hardening

Disable endpoints that are not required by the application.

For example, an application that delegates user provisioning to administrators may choose to disable anonymous user creation.

Endpoint exposure is a separate concern from authorization: an exposed endpoint must still enforce the applicable security policy.


## 9. Credential Resolution

UltimateAuth resolves incoming authentication credentials according to the effective authentication mode and grant delivery configuration.

Each authentication grant has a single configured transport. Credential resolution does not use an ordered list of alternative sources.

### Primary Authentication Credential

The effective authentication mode determines which credential establishes the authentication identity.

| Authentication mode | Primary credential |
|---|---|
| PureOpaque | Opaque session credential |
| Hybrid | Opaque session credential |
| SemiHybrid | JWT access token |
| PureJwt | JWT access token |

### Credential Transport

Incoming credentials are resolved from the configured cookie or request header.

- Cookie delivery reads the configured authentication cookie.
- Header delivery reads the effective request header using the expected header format.
- Query-string credential resolution is not supported.
- Missing or invalid credentials do not trigger fallback to another transport.
- Duplicate credential values are rejected.

Refresh tokens are resolved separately using their own grant delivery configuration.

### Default Request Header Names

When header delivery is active, the following request header names are used by default:

| Grant | Request header |
|---|---|
| Session | `uas` |
| Access token | `Authorization` |
| Refresh token | `uar` |

Access tokens are presented using the `Bearer` authorization scheme. Session and refresh token headers follow their configured header formats.

### Configuration Consistency

Active grants must not share the same cookie name, request header name, or response header name within their respective transport namespaces.

Conflicting effective grant configurations are rejected.

See the Grant Delivery section for configuration examples and delivery defaults.


## 10. Cookie Configuration

`options.Cookie` controls cookies used for authentication credentials.

UltimateAuth defines three cookie groups:

```csharp
options.Cookie.Session
options.Cookie.AccessToken
options.Cookie.RefreshToken
```

### Default Cookie Names

| Cookie | Default name |
|---|---|
| Session | `uas` |
| Access token | `uat` |
| Refresh token | `uar` |

The default cookie options use:

- `HttpOnly = true`
- `SecurePolicy = CookieSecurePolicy.Always`
- `Path = "/"`
- `Domain = null`
- `MaxAge = null`

`SameSite` is nullable and can be resolved through the applicable cookie and deployment policies.

### Customize Cookie Names

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Cookie.Session.Name = "myapp_session";
    options.Cookie.RefreshToken.Name = "myapp_refresh";
});
```

### Configure Cookie Scope

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Cookie.Session.Path = "/";
    options.Cookie.Session.Domain = null;
});
```

A null domain produces a host-only cookie.

Setting a parent domain can broaden cookie availability to subdomains and should be done only when necessary.

### Cookie Security

Avoid disabling `HttpOnly` or relaxing secure transport requirements for authentication cookies.

Cookie settings interact with:

- The deployment mode.
- Cross-site requests.
- Browser cookie policies.
- Credential delivery configuration.
- HTTPS requirements.

For cross-site deployments, configure cookie behavior together with CORS and the relevant browser security requirements.

## 11. Hub Deployment Mode

`options.HubDeploymentMode` describes how UAuthHub is deployed relative to the application.

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.HubDeploymentMode = UAuthHubDeploymentMode.Embedded;
});
```

### Available Modes

| Mode | Description |
|---|---|
| `Embedded` | Hub and application share the same origin |
| `Integrated` | Hub is separate but within the same-site boundary |
| `External` | Hub is hosted on a different site or domain |

The default is:

```csharp
UAuthHubDeploymentMode.Integrated
```

### Embedded

Suitable for applications hosting UltimateAuth within the same application and origin.

```csharp
options.HubDeploymentMode = UAuthHubDeploymentMode.Embedded;
```

### Integrated

Suitable for deployments such as:

```text
auth.example.com
app.example.com
```

where the authentication service and application are separate origins within the same site.

### External

Suitable for a separate authentication provider domain.

```csharp
options.HubDeploymentMode = UAuthHubDeploymentMode.External;
```

External deployment requires careful coordination of cookie policies, redirects, allowed origins, and browser restrictions.

The deployment mode influences authentication transport behavior; it is not merely descriptive metadata.

## 12. Hub Options

`options.Hub` configures UAuthHub integration.

### Available Properties

| Property | Default | Description |
|---|---|---|
| `ClientBaseAddress` | `null` | Optional client application base address |
| `AllowedClientOrigins` | Empty set | Allowed client origins |
| `FlowLifetime` | 5 minutes | Lifetime of Hub flow artifacts |
| `LoginPath` | `/login` | Hub login page path |

### Example

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Hub.ClientBaseAddress = "https://app.example.com";
    options.Hub.AllowedClientOrigins.Add("https://app.example.com");
    options.Hub.FlowLifetime = TimeSpan.FromMinutes(5);
    options.Hub.LoginPath = "/login";
});
```

The Hub flow lifetime is not the same as the authenticated session lifetime.

Hub artifacts support authentication orchestration and should generally be short-lived.

Only trusted origins should be included in `AllowedClientOrigins`.

## 13. Primary Credential Selection

UltimateAuth determines the primary authentication credential from the effective authentication mode.

| Authentication mode | Primary credential |
|---|---|
| PureOpaque | Session |
| Hybrid | Session |
| SemiHybrid | JWT access token |
| PureJwt | JWT access token |

Primary credential selection is not based on request paths, UI/API classification, or the presence of additional authentication headers.

The effective grant delivery configuration determines how the selected credential is transported.

For more information, see [Authentication Modes](/docs/fundamentals/auth-modes).

## 14. Credential Session Policy

`options.CredentialSessionPolicy` determines what happens to active session chains after credential changes.

### Available Properties

| Property | Default | Purpose |
|---|---|---|
| `OnSelfChange` | `PreserveCurrent` | User changes their own credential |
| `OnAdminChange` | `RevokeAll` | Administrator changes a user's credential |
| `OnRecovery` | `RevokeAll` | Credential recovery completes |

### Example

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.CredentialSessionPolicy.OnSelfChange = CredentialSessionBehavior.PreserveCurrent;
    options.CredentialSessionPolicy.OnAdminChange = CredentialSessionBehavior.RevokeAll;
    options.CredentialSessionPolicy.OnRecovery = CredentialSessionBehavior.RevokeAll;
});
```

### Available Behaviors

| Behavior | Effect |
|---|---|
| `PreserveAll` | Keep existing session chains |
| `PreserveCurrent` | Keep the current chain and revoke other applicable chains |
| `RevokeAll` | Revoke all applicable session chains |

For recovery flows, `PreserveCurrent` is not always meaningful because the user may not have an authenticated current session.

The current implementation treats this situation using the more restrictive `RevokeAll` behavior.

### Security Recommendation

Preserving the current session after a normal password change can provide a reasonable user experience.

Revoking all sessions after administrative credential changes or account recovery is generally more conservative.

Choose the policy according to the application's security requirements.

## 15. Credential Reset Options

`options.ResetCredential` configures credential recovery proof lifetimes and attempt limits.

### Defaults

| Property | Default | Description |
|---|---|---|
| `TokenValidity` | 30 minutes | Reset token lifetime |
| `CodeValidity` | 10 minutes | Numeric reset code lifetime |
| `MaxAttempts` | `3` | Maximum permitted recovery attempts |
| `CodeLength` | `6` | Numeric reset code length |

### Example

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.ResetCredential.TokenValidity = TimeSpan.FromMinutes(20);
    options.ResetCredential.CodeValidity = TimeSpan.FromMinutes(5);
    options.ResetCredential.MaxAttempts = 3;
    options.ResetCredential.CodeLength = 6;
});
```

`CodeLength` applies to numeric reset codes, not token-based recovery proofs.

### Important Security Boundary

Reset proofs must be delivered through a trusted server-side mechanism.

Do not return recovery tokens to anonymous callers simply to simplify a client-side reset form.

The application should provide the appropriate `ICredentialResetNotifier` implementation for supported recovery flows.

## 16. Login Identifier Options

`options.LoginIdentifiers` determines which identifier types can be used for login.

The default allowed types are:

```csharp
UserIdentifierType.Username
UserIdentifierType.Email
UserIdentifierType.Phone
```

### Restrict Login Identifier Types

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.LoginIdentifiers.AllowedTypes =
        new HashSet<UserIdentifierType>
        {
            UserIdentifierType.Email
        };
});
```

This configures email as the allowed login identifier type.

### Require Verification

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.LoginIdentifiers.RequireVerificationForEmail = true;
    options.LoginIdentifiers.RequireVerificationForPhone = true;
});
```

These settings control whether the corresponding identifiers must be verified before being accepted for login.

### Custom Resolvers

| Property | Default |
|---|---|
| `EnableCustomResolvers` | `true` |
| `CustomResolversFirst` | `true` |

These options control the participation and ordering of custom login identifier resolvers.

An identifier existing on a user account does not necessarily mean it is permitted for login.

Identifier management and login eligibility are separate concerns.

## 17. Identifier Validation

`options.IdentifierValidation` provides rules for usernames, email addresses, and phone numbers.

### Username Rules

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.IdentifierValidation.UserName.Enabled = true;
    options.IdentifierValidation.UserName.MinLength = 3;
    options.IdentifierValidation.UserName.MaxLength = 32;
    options.IdentifierValidation.UserName.AllowedRegex = "^[a-zA-Z0-9._-]+$";
});
```

### Default Validation Rules

| Identifier | Enabled | Minimum length | Maximum length |
|---|---|---|---|
| Username | `true` | `3` | `64` |
| Email | `true` | `3` | `256` |
| Phone | `true` | `3` | `24` |

Username validation additionally supports `AllowedRegex`.

The default username expression is:

```regex
^[a-zA-Z0-9._-]+$
```

### Identifier Behavior

`options.Identifiers` contains additional groups:

```csharp
options.Identifiers.Behavior
options.Identifiers.Validation
options.Identifiers.Normalization
options.Identifiers.Uniqueness
```

These configure identifier behavior beyond the top-level validation rules.

Identifier normalization and uniqueness are particularly important because they affect how duplicate identifiers are detected.

Use the provided options rather than implementing inconsistent normalization independently in the client.

### Identifier Limits

UltimateAuth supports configurable limits on the number of identifiers associated with each user.

By default, a user can have up to **10 active identifiers**, regardless of their type.

```csharp
options.Identifiers.Behavior.MaxIdentifiersPerUser = 10;
```

This is a global per-user limit. It applies to the combined number of usernames, email addresses, phone numbers, and custom identifiers.

#### Optional Per-Type Limits

Applications can optionally define limits for individual identifier types:

```csharp
options.Identifiers.Behavior.MaxIdentifiersPerUser = 10;

options.Identifiers.Behavior.MaxIdentifiersPerType = new()
{
    [UserIdentifierType.Username] = 2,
    [UserIdentifierType.Email] = 5,
    [UserIdentifierType.Phone] = 3
};
```

**Per-type limits are not configured by default.**

When no per-type limit is specified, only the global limit applies.

For example, with the configuration above, a user may have up to five email addresses, but the combined number of all active identifiers cannot exceed ten.

#### Default Behavior

| Option | Default | Description |
|---|---|---|
| `MaxIdentifiersPerUser` | `10` | Maximum total active identifiers per user |
| `MaxIdentifiersPerType` | Empty dictionary | Optional limits for individual identifier types |

The following rules apply:

- Primary and non-primary identifiers count equally.
- Soft-deleted identifiers do not count toward active limits.
- Self-service and administrative operations follow the same limits.
- Per-type limits do not override the global limit.
- Existing identifier behavior options remain applicable.

For example, `AllowMultipleUsernames = false` still prevents multiple usernames, even when the configured username limit is greater than one.

#### Limit Validation

When an identifier addition exceeds a configured limit, the operation is rejected with a validation error.

| Error Code | Meaning |
|---|---|
| `identifier_total_limit_exceeded` | The user has reached the global identifier limit |
| `identifier_type_limit_exceeded` | The user has reached the configured limit for that identifier type |

Applications should handle these errors and display appropriate feedback.

Identifier limits are enforced by the Users application layer rather than individual persistence stores.

## 18. User Profile Options

`options.UserProfile` controls profile-related capabilities.

The current option is:

```csharp
options.UserProfile.EnableMultiProfile
```

Its default is `false`.

### Enable Multiple Profiles

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.UserProfile.EnableMultiProfile = true;
});
```

This allows applications to use UltimateAuth's multiple-profile capability where supported by the user domain.

For example, an application may maintain separate profile contexts for different purposes.

Multi-profile support does not create separate user identities or independent authentication accounts.

## 19. Multi-Tenant Options

`options.MultiTenant` controls whether tenant-aware behavior is enabled and how tenant identifiers are resolved.

### Available Properties

| Property | Default | Description |
|---|---|---|
| `Enabled` | `false` | Enable multi-tenant behavior |
| `NormalizeToLowercase` | `true` | Normalize tenant identifiers |
| `EnableRoute` | `false` | Resolve tenants from routes |
| `EnableHeader` | `false` | Resolve tenants from headers |
| `EnableDomain` | `false` | Resolve tenants from hosts |
| `HeaderName` | `X-Tenant` | Tenant header name |

### Example: Header-Based Tenant Resolution

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.MultiTenant.Enabled = true;
    options.MultiTenant.EnableHeader = true;
    options.MultiTenant.HeaderName = "X-Tenant";
});
```

### Example: Domain-Based Resolution

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.MultiTenant.Enabled = true;
    options.MultiTenant.EnableDomain = true;
});
```

Multiple resolution mechanisms can be enabled.

The server composes the configured tenant resolvers according to its resolution infrastructure.

### Security Boundary

Tenant identification is not tenant authorization.

A request providing another tenant identifier must not gain access to that tenant without appropriate authorization.

The server remains responsible for tenant isolation.

## 20. Pagination Options

`options.Pagination` controls pagination defaults and maximum page sizes.

| Property | Default |
|---|---|
| `DefaultPageSize` | `250` |
| `MaxPageSize` | `1000` |

### Example

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Pagination.DefaultPageSize = 50;
    options.Pagination.MaxPageSize = 200;
});
```

These settings affect paginated queries exposed by UltimateAuth domain services.

For administrative interfaces, choosing a moderate page size can reduce unnecessary data transfer and processing.

## 21. Navigation Options

`options.Navigation` configures automatic authentication navigation behavior.

### Available Properties

| Property | Default |
|---|---|
| `EnableAutomaticNavigationRedirect` | `true` |
| `LoginResolver` | `null` |
| `AccessDeniedResolver` | `null` |

### Disable Automatic Redirects

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Navigation.EnableAutomaticNavigationRedirect = false;
});
```

### Custom Login Redirect

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Navigation.LoginResolver = context =>
    {
        return "/account/login";
    };
});
```

### Custom Access Denied Redirect

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Navigation.AccessDeniedResolver = context =>
    {
        return "/account/access-denied";
    };
});
```

These delegates receive the current `HttpContext`.

The application should return valid, trusted navigation destinations.

Avoid constructing redirects from unvalidated user-controlled URLs.

## 22. Credential Delivery and Authentication Responses

UltimateAuth separates credential delivery from navigation behavior.

Authentication grant delivery and incoming credential transport are configured through `options.GrantDelivery`:

```csharp
options.GrantDelivery.Default
options.GrantDelivery.Session
options.GrantDelivery.AccessToken
options.GrantDelivery.RefreshToken
```

Each grant can have its own delivery configuration.

### Mode-Specific Delivery Defaults

| Authentication Mode | Session | Access Token | Refresh Token |
|---|---|---|---|
| PureOpaque | Cookie | Not issued | Not issued |
| Hybrid | Cookie | Header | Cookie |
| PureJwt | Not issued | Header | Cookie |

These are the built-in defaults before application-profile adaptation and explicit configuration.

For MAUI, grants that would otherwise use cookie delivery default to header delivery.

### Configure Grant Delivery

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.AuthMode = UAuthMode.PureJwt;

    options.GrantDelivery.AccessToken.Mode = GrantDeliveryMode.Header;
    options.GrantDelivery.RefreshToken.Mode = GrantDeliveryMode.Cookie;
});
```

An explicit per-grant delivery mode takes precedence over the global delivery default and the built-in mode-specific default.

Only credentials available in the selected authentication mode can be configured for delivery.

### Request and Response Headers

Request and response headers serve different purposes.

Response headers deliver newly issued credentials to the client. Request headers present credentials for authentication or refresh.

| Grant | Default response header | Default request header |
|---|---|---|
| Session | `uas` | `uas` |
| Access token | `uat` | `Authorization` |
| Refresh token | `uar` | `uar` |

The access token response header can be customized independently of the incoming `Authorization: Bearer` convention.

Session and refresh token headers use their configured header names and formats in both directions.

Header names are case-insensitive. Active grants must use distinct header names within each direction.

### Redirect Configuration

Login and logout redirect behavior is configured separately:

```csharp
options.Redirect.Login
options.Redirect.Logout
```

A redirect is a navigation concern, not an authentication credential.

### Login Transport Discovery

The client discovers whether the effective server configuration supports navigation-based login or requires fetch-based submission.

Header-delivered access tokens require a transport that allows the client to observe and process the authentication response.

Applications should normally allow the client to select the appropriate login transport automatically.

### Security Considerations

Credential delivery must be compatible with the selected authentication mode, application profile, and deployment topology.

Browser cookie restrictions, CORS policies, trusted origins, and token storage behavior remain relevant regardless of the selected transport.

For additional client-side behavior, see [Authentication](/docs/client-sdk/authentication).

## 23. Diagnostics Options

`options.Diagnostics` provides optional diagnostic behavior.

The current property is:

```csharp
options.Diagnostics.EnableRefreshDetails
```

Its default is `false`.

### Example

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Diagnostics.EnableRefreshDetails = false;
});
```

When enabled, the option allows additional refresh-related diagnostic response information, such as the `X-UAuth-Refresh` header.

This is primarily useful during development and debugging.

Avoid enabling detailed authentication diagnostics in production unless the exposure is understood and justified.

## 24. Authentication Lifecycle Events

`options.Events` exposes server-side authentication lifecycle callbacks.

### Available Events

```csharp
options.Events.OnAnyEvent
options.Events.OnUserLoggedIn
options.Events.OnUserLoggedOut
```

### Example: Login Logging

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Events.OnUserLoggedIn = context =>
    {
        // Record the successful login.
        return Task.CompletedTask;
    };
});
```

### Example: Global Event Handler

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Events.OnAnyEvent = context =>
    {
        // Process an authentication lifecycle event.
        return Task.CompletedTask;
    };
});
```

Lifecycle events are intended for lightweight reactions such as logging, metrics, and notifications.

They should not replace security decisions, authentication validation, or application policies.

See [Advanced Configuration](/docs/configuration/advanced-configuration) for event and extension guidance.

## 25. In-Memory Auth Artifact Store

UltimateAuth uses a bounded in-memory store by default for temporary authentication artifacts, including PKCE authorization codes and login preview receipts.

Expired artifacts are rejected on access and periodically removed in the background, even when they are never accessed again. The store also enforces a maximum number of entries to prevent unbounded accumulation.

**Default configuration**

| Option | Default | Description |
|---|---|---|
| `AuthArtifacts.MaxEntries` | `50,000` | Maximum retained artifacts per application instance |
| `AuthArtifacts.CleanupInterval` | `1 minute` | Interval between expiration cleanup passes |

These defaults require no additional configuration.

To customize them:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.AuthArtifacts.MaxEntries = 200_000;
    options.AuthArtifacts.CleanupInterval = TimeSpan.FromMinutes(5);
});
```

When capacity is reached, the store attempts to reclaim expired entries. If it remains full, new artifacts are rejected without evicting valid authentication proofs.

Expiration is always enforced when an artifact is accessed or consumed, independently of the cleanup interval. Atomic consume-once semantics are preserved.

**Deployment notes:** Capacity limits are process-local, not shared across application instances. Custom `IAuthStore` implementations are responsible for their own expiration and capacity management. Choose limits according to expected authentication traffic and available memory.

## 26. Effective Server Options

The configured `UAuthServerOptions` instance is the base configuration.

At runtime, UltimateAuth can resolve:

```csharp
EffectiveUAuthServerOptions
```

The current resolution process is:

```text
Configured UAuthServerOptions
            |
            v
      Resolve auth mode
            |
            v
      Clone base options
            |
            v
      Apply mode defaults
            |
            v
  Apply ConfigureMode overrides
            |
            v
  EffectiveUAuthServerOptions
```

This means that the effective settings used for a `Hybrid` client can differ from those used for a `PureOpaque` client.

### Example

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Session.Lifetime = TimeSpan.FromDays(7);

    options.ConfigureMode(UAuthMode.Hybrid, mode =>
    {
        mode.Token.AccessTokenLifetime = TimeSpan.FromMinutes(5);
    });

    options.ConfigureMode(UAuthMode.PureOpaque, mode =>
    {
        mode.Session.IdleTimeout = TimeSpan.FromDays(3);
    });
});
```

The original options remain the common starting point.

Mode defaults and overrides determine the effective values for the resolved mode.

For implementation details and inspection of effective options, see [Advanced Configuration](/docs/configuration/advanced-configuration).

## 27. Validation and Configuration Safety

UltimateAuth Server registers multiple options validators and enables startup validation.

These validators cover areas including:

- Login settings.
- Session settings.
- Token settings.
- PKCE.
- Multi-tenancy.
- Identifier configuration.
- Pagination.
- General server configuration.

### Example: Invalid Session Lifetime

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Session.Lifetime = TimeSpan.Zero;
});
```

The server rejects an invalid session lifetime under the applicable validation rules.

### Example: Invalid Base Path

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.Endpoints.BasePath = "//auth";
});
```

The general server validator rejects paths containing `//`.

### Validation Limitations

Startup validation protects the configured options according to the registered validators.

It does not guarantee that every custom service implementation or mode-specific override is secure.

When using advanced customization, test the resulting effective configuration and authentication flows.

## 28. Complete Configuration Example

The following example combines several commonly used server settings.

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    // Authentication modes
    options.AllowedModes =
    [
        UAuthMode.PureOpaque,
        UAuthMode.Hybrid
    ];

    // Login security
    options.Login.MaxFailedAttempts = 5;
    options.Login.LockoutDuration = TimeSpan.FromMinutes(15);
    options.Login.IncludeFailureDetails = false;

    // Sessions
    options.Token.SessionIdLifetime = TimeSpan.FromDays(7);
    options.Session.MaxLifetime = TimeSpan.FromDays(30);

    // Token identity
    options.Token.Issuer = "MyApplication";
    options.Token.Audience = "MyApplicationApi";

    // Hybrid-specific token lifetime
    options.ConfigureMode(UAuthMode.Hybrid, mode =>
    {
        mode.Token.AccessTokenLifetime = TimeSpan.FromMinutes(10);
    });

    // PKCE
    options.Pkce.AuthorizationCodeLifetimeSeconds = 120;

    // Hub deployment
    options.HubDeploymentMode = UAuthHubDeploymentMode.Integrated;
    options.Hub.ClientBaseAddress = "https://app.example.com";
    options.Hub.AllowedClientOrigins.Add("https://app.example.com");

    // Credential security
    options.CredentialSessionPolicy.OnSelfChange = CredentialSessionBehavior.PreserveCurrent;
    options.CredentialSessionPolicy.OnAdminChange = CredentialSessionBehavior.RevokeAll;
    options.CredentialSessionPolicy.OnRecovery = CredentialSessionBehavior.RevokeAll;

    // Credential recovery
    options.ResetCredential.TokenValidity = TimeSpan.FromMinutes(30);
    options.ResetCredential.MaxAttempts = 3;

    // Identifier login rules
    options.LoginIdentifiers.RequireVerificationForEmail = true;

    // Endpoint exposure
    options.Endpoints.Authentication = true;
    options.Endpoints.Session = true;
    options.Endpoints.Credentials = true;
    options.Endpoints.Authorization = true;

    // Pagination
    options.Pagination.DefaultPageSize = 50;
    options.Pagination.MaxPageSize = 200;

    // Diagnostics
    options.Diagnostics.EnableRefreshDetails = false;
});
```

This is an illustrative configuration, not a universal production preset.

Applications should choose session lifetimes, authentication modes, credential transport, tenant behavior, and endpoint exposure according to their own deployment and security requirements.

## 29. Common Configuration Mistakes

### Configuring Core Options Separately

When using `AddUltimateAuthServer()`, configure Core-defined options through `UAuthServerOptions`.

A separate `UAuthOptions` configuration does not automatically override the server's composed options.

### Assuming AllowedModes Selects the Mode

`AllowedModes` is a restriction.

Mode selection is performed by the authentication mode resolver.

### Ignoring Mode Defaults

Mode-specific defaults can replace globally configured values.

Use `ConfigureMode()` for explicit mode-specific behavior.

### Enabling Unsupported Modes

An authentication mode appearing in an enum does not guarantee runtime support.

### Treating Reserved Session Options as Enforced Security Features

Some device and session-chain options are reserved for future enforcement.

Verify actual runtime support before relying on them.

### Exposing Unnecessary Endpoints

Disable endpoint groups or actions that the application does not require.

### Allowing Query-String Credentials Without a Specific Need

Query-string credentials can leak through URLs and infrastructure logs.

### Weakening Cookie Security

Do not relax secure transport or cookie protections without understanding the consequences.

### Assuming Configuration Validation Covers Everything

Startup validation does not replace testing, infrastructure security, or validation of custom extension implementations.

## 30. Server Options Quick Reference

| Configuration group | Typical use |
|---|---|
| `AllowedModes` | Permitted authentication modes |
| `AuthArtifacts` | In-memory authentication artifact capacity and expiration cleanup |
| `AuthResponse` | Credential delivery |
| `ConfigureMode()` | Mode-specific option overrides |
| `Cookie` | Cookie security and scope |
| `CredentialSessionPolicy` | Session invalidation after credential changes |
| `DeviceLimits` | Enforced global and per-type active-device admission limits |
| `Diagnostics` | Refresh diagnostics |
| `Endpoints` | Endpoint exposure |
| `Events` | Authentication lifecycle callbacks |
| `GrantDelivery` | Grant transport and credential resolution |
| `Hub` | Hub integration |
| `HubDeploymentMode` | Hub deployment topology |
| `Identifiers` | Identifier behavior |
| `IdentifierValidation` | Identifier validation |
| `Login` | Login attempts and lockout |
| `LoginIdentifiers` | Login identifier eligibility |
| `MultiTenant` | Tenant resolution |
| `Navigation` | Authentication redirects |
| `OnConfigureEndpoints` | Advanced endpoint customization |
| `Pagination` | Query page limits |
| `Pkce` | PKCE code lifetime |
| `ResetCredential` | Credential recovery rules |
| `Session` | Session expiration and lifecycle |
| `Token` | Token issuance and lifetime |
| `UserProfile` | Multi-profile capability |

## Next Steps

- [Configuration Overview](/docs/configuration/configuration) — Understand the configuration architecture and precedence.
- [Client Options](/docs/configuration/client-options) — Configure client SDK behavior.
- [Advanced Configuration](/docs/configuration/advanced-configuration) — Explore effective options, mode resolution, and extension points.
- [Session Management](/docs/client/session-management) — Manage sessions through the client.
- [Authentication](/docs/client/authentication) — Use the client authentication flows.
