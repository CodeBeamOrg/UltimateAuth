---
title: Deploy to Production
order: 4
group: how-to-guides
---

# Deploy to Production

Running UltimateAuth locally and running it in production are two different things.

A working authentication flow is the first step. Before making your application available to real users, you should ensure that your authentication infrastructure is secure, persistent, and correctly configured for your deployment environment.

## Before You Begin

We recommend following these three steps:

1. **[QuickStart](/docs/getting-started/quickstart)** — Build a working application and experience the basic authentication flows.
2. **[Real-World Setup](/docs/getting-started/real-world-setup)** — Configure UltimateAuth for your application architecture, database, authentication mode, and integration requirements.
3. **Deploy to Production** — Use this guide to review your configuration and verify that your application is ready for real users.

You do not need to repeat the installation process. This guide helps you review what you have already configured, identify missing requirements, and avoid common deployment mistakes.

Not every check applies to every application. Consider your authentication mode, application profile, and deployment architecture when reviewing each section.

## 1. Review Your Application Configuration

- [ ] The application runs with production configuration.
- [ ] The authentication mode and application profile match the intended architecture.
- [ ] Client, authentication server and Resource API addresses are correct.
- [ ] Sample accounts, development-only services, and temporary configuration overrides are removed.

### Learn More

- [Real-World Setup](/docs/getting-started/real-world-setup)
- [Authentication Modes](/docs/fundamentals/auth-modes)
- [Server Options](/docs/configuration/server-options)
- [Client Options](/docs/configuration/client-options)

## 2. Configure Persistent Storage

- [ ] Authentication data is stored in durable storage.
- [ ] Database migrations are reviewed and applied.
- [ ] Database backup and restoration procedures are tested.
- [ ] Automatic database resets and sample data seeding are disabled.

### Why This Matters

In-memory storage is convenient for development, testing, and demonstrations. However, authentication data stored in memory can be lost when the application restarts.

Production applications should preserve the users, credentials, sessions, devices, and other authentication data required by their configuration.

If your application runs on multiple server instances, those instances must use compatible shared storage wherever authoritative authentication state is required.

### How to Verify

Create a test account in a staging environment, sign in, and restart the application.

Verify that the account and the authentication state expected to survive a restart remain available.

When using Entity Framework Core, review the generated migrations and apply them as a controlled deployment step. Back up existing databases before applying schema changes.

### Learn More

- [Persistent Storage with Entity Framework Core](/docs/getting-started/real-world-setup#persistent-storage-with-entity-framework-core)
- [Configure EF Core and Migrations](/docs/how-to-guides/configure-ef-core)

## 3. Configure Cryptographic Keys

- [ ] Required cryptographic keys are configured.
- [ ] Keys are generated independently and securely.
- [ ] Keys are stored outside source control.
- [ ] Keys remain available after application restarts and container replacements.
- [ ] Server instances and Resource APIs use compatible keys where required.

### Why This Matters

Cryptographic keys are part of your authentication infrastructure, not temporary application settings.

Losing or unexpectedly changing a key can invalidate existing tokens or prevent stored authentication data from being used correctly.

With the default UltimateAuth Server registrations, configure persistent, independently generated Base64 keys for:

- `TokenHashingKey`
- `JwtSigningKey`

These settings are available through `UAuthServerOptions.Cryptography`. The standard server configuration section is `UltimateAuth:Server`.

Use a secret manager, protected environment configuration, or another secure configuration provider.

Never expose server-side cryptographic keys to browser applications.

### Authentication Mode Considerations

| Mode | What to Verify |
| --- | --- |
| PureOpaque | Required server-side keys and authoritative session storage are available. |
| Hybrid | Hashing material, session storage, token storage, and any required Hub connectivity are preserved. |
| SemiHybrid | JWT signing and verification settings are compatible, and authoritative Hub checks are correctly configured where used. |
| PureJwt | JWT signing and verification settings are compatible across the issuer and validating APIs. Required refresh state and hashing material are preserved. |

For JWT-based modes, verify issuer, audience, algorithms, and verification keys. Symmetric JWT verification material must be protected as signing-capable secret material.

Plan key rotation before it becomes necessary. Do not replace production keys without considering existing credentials and tokens.

### Learn More

- [Cryptographic Key Configuration](/docs/getting-started/real-world-setup#cryptographic-key-configuration)
- [Server Options](/docs/configuration/server-options)
- [Token Security](/docs/security/token-security)

## 4. Configure HTTPS and Reverse Proxies

- [ ] The application is accessible through HTTPS.
- [ ] HTTPS terminates at a trusted boundary.
- [ ] Forwarded headers are configured when running behind a reverse proxy.
- [ ] Only trusted proxies or networks are accepted.
- [ ] The application resolves the correct request scheme and client IP address.

### Why This Matters

Authentication depends on information about the incoming request, including its security context and origin.

When running behind a reverse proxy, the application may otherwise see the proxy's IP address instead of the actual client IP address, or interpret an HTTPS request as HTTP.

This can affect cookie behavior, redirects, rate limiting and other security mechanisms.

Configure forwarded-header handling before HTTPS redirection and authentication middleware.

### How to Verify

Access your staging application through the same reverse proxy configuration planned for production.

Verify that the application recognizes HTTPS requests correctly and resolves the expected client IP address.

Do not trust forwarded headers from arbitrary clients.

### Learn More

- [Client IP Address & Reverse Proxy](/docs/getting-started/real-world-setup#client-ip-address--reverse-proxy)
- [ASP.NET Core Proxy and Load Balancer Configuration](https://learn.microsoft.com/aspnet/core/host-and-deploy/proxy-load-balancer)

## 5. Review Cookies, Origins, and Browser Security

- [ ] Authentication cookies use appropriate security settings.
- [ ] Cookie domains and paths are scoped appropriately.
- [ ] Trusted browser origins are explicitly configured.
- [ ] CORS allows only the required origins and credential behavior.
- [ ] Login and logout redirect destinations are reviewed independently.
- [ ] Antiforgery protection is enabled where required. (Enabled by default)

### Why This Matters

An authentication configuration that works on localhost may behave differently when deployed across real domains, subdomains, and separate applications.

Review the `Secure`, `HttpOnly`, and `SameSite` behavior of authentication cookies according to your deployment architecture.

If your client and authentication server use different origins, verify both CORS and cookie configuration. These mechanisms solve different problems, and configuring one does not automatically configure the other.

Keep UltimateAuth antiforgery protection enabled for its protected browser flows.

Application-owned cookie-authenticated operations, including Resource API endpoints, must also have appropriate CSRF protection. UltimateAuth's protection of its own flows does not automatically protect every application endpoint.

### How to Verify

Test authentication using the actual browser origins planned for production.

Verify that login, refresh, protected requests, and logout work correctly without unnecessarily broadening cookie scope or trusted origins.

### Learn More

- [Server Options](/docs/configuration/server-options)
- [Client Options](/docs/configuration/client-options)
- [Resource API Requests](/docs/client-sdk/resource-api-requests)

## 6. Review Authentication and Authorization Policies

- [ ] Protected server resources enforce authorization.
- [ ] Password and credential policies match application requirements.
- [ ] Authentication rate limits are reviewed.
- [ ] Concurrency limits are reviewed.
- [ ] Authentication lockout behavior is reviewed.
- [ ] Session and device policies match application requirements.

### Why This Matters

UltimateAuth provides built-in authentication and security mechanisms, but every application has different security requirements.

Review the available policies and their effective configuration instead of assuming that every default is appropriate for your application.

For example, an internal administration application may require different session lifetimes, password policies, or device restrictions than a public consumer application.

Remember that hiding a page or component in the user interface is not a substitute for server-side authorization.

### How to Verify

Attempt to access protected resources without authentication and with an authenticated account that lacks the required permissions.

Verify that access is denied in both cases.

Test rate limiting, concurrency limiting, and lockout behavior through your actual deployment topology. If limiter state is local to each replica, account for this when configuring infrastructure-level protections.

### Learn More

- [Protect a Page](/docs/how-to-guides/protect-a-page)
- [Define Authorization Policies](/docs/how-to-guides/define-authorization-policies)
- [Password Policy & History](/docs/security/password-policy)
- [Rate Limiting](/docs/security/rate-limiting)
- [Concurrency Limiting](/docs/security/concurrency-limiting)
- [Authentication Lockout](/docs/security/authentication-lockout)

## 7. Configure Credential Recovery and Verification

If your application provides password recovery, identifier verification, or similar flows, review the following:

- [ ] Production notification services are configured.
- [ ] Development notifiers and debug verifiers are disabled.
- [ ] Recovery and verification messages reach the intended recipients.
- [ ] Expired and invalid verification codes are rejected.

### Why This Matters

Development notification services may expose verification codes or simulate message delivery without actually sending anything.

Production recovery and verification flows must use real, trusted delivery mechanisms appropriate for your application.

A successful login does not prove that account recovery or identifier verification is correctly configured.

### How to Verify

Complete the entire recovery or verification flow using a real test recipient in your staging environment.

Verify both successful and unsuccessful attempts, including expired and invalid codes.

### Learn More

- [Development and Production Differences](/docs/getting-started/real-world-setup#15-development-and-production-differences)

## 8. Prepare for Multiple Server Instances

This section applies when deploying multiple replicas, containers, or load-balanced application instances.

- [ ] Required authentication stores are shared across instances.
- [ ] Cryptographic keys are consistent across instances where required.
- [ ] Cookie-backed antiforgery works across instances.
- [ ] Required ASP.NET Core Data Protection keys are persisted and shared.
- [ ] Instance-local security limits are accounted for.
- [ ] Replacing an instance does not unexpectedly invalidate authentication state.

### Why This Matters

A configuration that works on a single server does not necessarily work when requests are distributed across multiple instances.

One instance may issue a credential that another instance cannot validate if their cryptographic configuration or authentication state is inconsistent.

When using cookie-backed antiforgery across multiple instances, configure ASP.NET Core Data Protection with a durable, shared key ring and the same application discriminator for replicas of the same application.

Protect the key ring at rest and restrict access to it. Separate applications should maintain appropriate isolation boundaries.

### How to Verify

Sign in through one instance and perform subsequent authenticated requests through another.

Restart or replace an instance and repeat the authentication flows.

Verify that authentication, refresh, and antiforgery behave consistently.

### Learn More

- [Real-World Setup](/docs/getting-started/real-world-setup)
- [ASP.NET Core Data Protection Configuration](https://learn.microsoft.com/aspnet/core/security/data-protection/configuration/overview)

## 9. Test the Complete Authentication Lifecycle

Before deployment, test the authentication features your application actually uses.

| Operation | Expected Behavior |
| --- | --- |
| Login | Valid credentials succeed and invalid credentials are rejected. |
| Protected resources | Unauthenticated or unauthorized requests are denied. |
| Token refresh | Authentication is renewed according to the selected mode and configuration. |
| Logout | Authentication is terminated according to the selected mode. |
| Session revocation | Revoked sessions are rejected according to the applicable validation strategy. |
| Device revocation | Revocation affects the intended device and associated authentication state. |
| Credential changes | New credentials work and existing authentication state follows the configured policies. |
| Account recovery | Valid recovery attempts succeed and invalid attempts are rejected. |
| Application restart | Required authentication data and cryptographic keys remain available. |

### Understand Your Validation Strategy

Not every authentication mode provides the same revocation guarantees.

In JWT-based modes, an already-issued access token validated locally may remain valid until its expiration, even after logout or session revocation.

If your application requires immediate enforcement of session or account changes, verify that your selected mode and validation strategy provide the required behavior.

Test these scenarios explicitly rather than relying only on successful login and logout.

### Learn More

- [Authentication Modes](/docs/fundamentals/auth-modes)
- [Token Security](/docs/security/token-security)

## 10. Perform the Production Deployment

Once the previous checks are complete, you are ready to prepare the actual rollout.

A recommended deployment sequence is:

1. Prepare a staging environment that reflects your production architecture.
2. Provision production secrets, persistent storage, and infrastructure configuration.
3. Back up the existing database and application configuration.
4. Review and apply required database migrations as a controlled deployment step.
5. Deploy the compatible application version.
6. Verify authentication and authorization through the actual production infrastructure.
7. Enable or restore normal application traffic.
8. Monitor application health, authentication failures, and unexpected security-related behavior.

For existing applications, review the relevant UltimateAuth migration guides before upgrading.

Make sure you have a recovery plan for application deployment failures, incompatible database changes, and unavailable cryptographic keys.

## Final Notes

Production readiness is not a separate UltimateAuth feature or a single configuration option.

It is the result of combining the correct application architecture, secure configuration, persistent infrastructure, and verified authentication behavior.

UltimateAuth provides the authentication foundation. Your application and deployment environment determine how that foundation is configured and operated.

Return to this checklist whenever you introduce a significant authentication change, upgrade UltimateAuth, change your deployment architecture, or add new application instances.