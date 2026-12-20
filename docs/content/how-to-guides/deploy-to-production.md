---
title: Deploy to Production
order: 4
group: how-to-guides
---

# Deploy to Production

Start with a working [integration](/docs/getting-started/real-world-setup). Record each client origin, authentication server and Resource API, the resolved profile and mode, and each credential transport. Verify the same topology in staging.

## Deployment workflow

1. Build a staging environment with the same provider, reverse proxy, browser origins and number of server replicas planned for production.
2. Provision secrets and a durable data store. Apply reviewed migrations against a disposable copy of the existing database and verify login for an existing user.
3. Configure middleware, cookies and trust boundaries. Exercise requests that alternate between replicas and requests from the actual browser origins.
4. Back up the live configuration and database before scheduling the rollout. Apply migrations as a controlled deployment step, start the compatible host version, run the checks below and then restore traffic.

## Storage and schema

Use durable, shared stores for the domains required by your modes. Use the EF Core bundle with a compatible database provider or supply and verify the required stores. The repository demonstrates SQLite. Generate and review migrations in your own migrations project and apply them once as a deployment step. Back up the database and rehearse both upgrade and restoration. Disable sample seeding, database resets, debug verifiers, and development notifiers. See [EF Core setup](/docs/getting-started/real-world-setup#persistent-storage-with-entity-framework-core) and [upgrading to 0.2.0](/docs/migration/v0.2.0).

## Secrets and validation

- **PureOpaque:** Session validation uses server-side state. The built-in server registrations still validate their configured signing and hashing keys at startup.
- **Hybrid:** Preserve hashing material and all session and token stores. The separate Resource API session path validates through the Hub.
- **SemiHybrid:** Supply issuer signing and hashing material and compatible Resource API verification keys. Standard JWT validation can continue locally until expiry. Configure the trusted Hub for authoritative checks.
- **PureJwt:** Supply issuer signing material and compatible verification at each API. Keep any refresh state and hashing material required by your configured providers. A locally validated access token can remain valid until expiry after logout.

For the default Server registrations, set independently generated, persistent Base64 keys through `UAuthServerOptions.Cryptography.TokenHashingKey` and `JwtSigningKey`. Use a secret manager or protected configuration source. The stock configuration section is `UltimateAuth:Server`. Programmatic bindings in the tutorials read their own explicit paths. Use consistent keys across replicas and retain necessary verification keys throughout a coordinated rotation. Treat symmetric JWT verification material as signing-capable secret material. Never put it in a browser app. See [Server Options](/docs/configuration/server-options) and [Token Security](/docs/security/token-security).

When cookie-backed antiforgery uses ASP.NET Core Data Protection on more than one instance, configure the same application discriminator and a durable key ring shared by replicas of that application. Restrict access and protect keys at rest. Use separate application boundaries where appropriate. [ASP.NET Core Data Protection configuration](https://learn.microsoft.com/aspnet/core/security/data-protection/configuration/overview)

## Browser and proxy settings

Terminate HTTPS at a trusted boundary. Configure known proxies or networks and run forwarded-header handling before HTTPS redirection and auth middleware. Confirm the app sees the intended scheme and client IP. Use explicit trusted origins and return destinations. Review `Redirect.Login` and `Redirect.Logout` independently. Use exact allowed browser origins and enable credential delivery only when needed. Keep authentication cookies scoped as narrowly as the deployment permits. Test Secure, HttpOnly, SameSite and cross-origin credential behavior in the target browsers. CORS and cookies solve different parts of cross-origin delivery.

Keep UltimateAuth antiforgery enabled for its protected browser flows. Configure and validate CSRF protection independently for application-owned cookie-authenticated mutations, including Resource API routes. Enforce server-side authorization on all protected resources. See [Resource API requests](/docs/client-sdk/resource-api-requests).

## Operational checks

- Test login, denial, refresh, device/session revocation and logout on the selected modes, including requests that move between replicas.
- Verify rate and concurrency limits and lockout behavior behind the actual proxy. Check whether the configured limiter state is replica-local and account for upstream limits. See [Rate Limiting](/docs/security/rate-limiting), [Concurrency Limiting](/docs/security/concurrency-limiting), and [Authentication Lockout](/docs/security/authentication-lockout).
- Verify recovery delivery, generic initiation acknowledgement and proof rejection with test accounts. Avoid logging recovery secrets. Follow [Configure recovery delivery](/docs/how-to-guides/configure-credential-recovery).
- Restart and replace a replica. Check database connectivity, key availability and cookie-backed antiforgery. Measure acceptance of already-issued JWTs after a session or account change under both applicable validation strategies.
