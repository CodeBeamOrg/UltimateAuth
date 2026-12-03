---
title: Core Concepts
order: 2
group: fundamentals
---

# Core Concepts

Authentication is more than signing in, issuing a token, or checking whether a request is authorized. It is an ongoing relationship between an identity, an application, and the authority responsible for establishing trust.

UltimateAuth builds this relationship around a small set of well-defined concepts. These concepts remain consistent across different applications, authentication modes, and deployment architectures.

Understanding them makes it easier to reason about authentication without getting lost in its implementation details.

## Identity, Identifier, and Credential

Authentication begins with three closely related but distinct concepts.

| Concept | Meaning |
|---|---|
| **Identity** | Who the user is within the system. |
| **Identifier** | How the user is recognized, such as a username or email address. |
| **Credential** | What the user presents to establish proof of their identity. |

An identifier helps the system find an identity. A credential helps establish trust in that identity.

Keeping these concepts separate allows an identity to evolve independently of the identifiers and credentials associated with it.

## Surrogate — Continuing Authentication

Once an identity has been authenticated, repeatedly presenting the original credential would be unnecessary and would increase its exposure.

The concept of a **surrogate** aims to address this.

A surrogate is system-issued secondary authentication data that substitutes for the original credential during subsequent authenticated interactions.

Think of a surrogate as a stunt double. Instead of exposing the original actor to every risky scene, a substitute takes their place. Similarly, a surrogate allows authentication to continue without repeatedly exposing the original credential.

Unlike the original credential, a surrogate can have its own lifetime, restrictions, and renewal rules. Depending on the authentication mode, it may also be independently invalidated.

Users do not need to know, understand, or remember their surrogates. UltimateAuth and the participating applications manage them on the user's behalf.

### Surrogates and Tokens

A **surrogate** describes the role of authentication data. A **token** is its concrete representation.

UltimateAuth recognizes three kinds of authentication surrogates:

| Surrogate | Purpose |
|---|---|
| **Session ID** | References a server-managed authenticated session. |
| **Access Token** | Provides authentication for subsequent requests. |
| **Refresh Token** | Renews authentication without presenting the original credential again. |

Not every authentication mode uses all three kinds.

A token may be opaque or self-contained, such as a JWT. Its format does not define its purpose.

Similarly, a session identifier carried only as metadata is not a surrogate unless it can itself be used for authentication.

## Authority and Lineage

Authentication requires an **authority** responsible for establishing trust and defining the rules under which that trust continues.

In UltimateAuth, the authentication authority governs authentication, token issuance, and the applicable lifecycle policies.

Authority does not necessarily require a server-side lookup for every request. Different authentication modes allow trust to be evaluated in different ways.

When server-managed authentication continuity is required, UltimateAuth organizes it through a structure called **lineage**.

Lineage consists of three levels:

- **Root** — The user-level authentication authority.
- **Chain** — A continuous authentication lifecycle, typically associated with a device context.
- **Session** — An individual authenticated instance within a chain.

This structure allows UltimateAuth to distinguish between renewing a session, ending a particular authentication lifecycle, and managing authentication at the user level.

Not every authentication mode requires lineage.

## Flow, Mode, and Application Profile

UltimateAuth separates three dimensions of authentication that are often tightly coupled in traditional implementations.

| Concept | Question it answers |
|---|---|
| **Flow** | What authentication operation is taking place? |
| **Mode** | How is authentication established and maintained? |
| **Application Profile** | What kind of application is participating? |

A login, refresh, or logout is a **flow**.

PureOpaque, Hybrid, SemiHybrid, and PureJwt are authentication **modes**.

Blazor, .NET MAUI, web servers, and Resource APIs represent different **application profiles**.

These dimensions work together without being treated as the same concern. A login remains a login regardless of the selected authentication mode or the application initiating it.

This separation is what allows UltimateAuth to provide a unified authentication experience across different environments.

## Transport

Authentication data needs a way to travel between participating applications.

**Transport** defines how a surrogate is carried, such as through an HTTP cookie or header.

Transport is independent of the surrogate's purpose and token format. An access token does not become a different kind of surrogate simply because it is transported through a cookie instead of a header.

UltimateAuth uses application-aware defaults to reduce configuration complexity while allowing developers to customize transport when their architecture requires it.

## Validation, Authorization, and Policy

Receiving authentication data does not automatically establish trust.

UltimateAuth distinguishes between three responsibilities:

- **Validation** determines whether authentication evidence can be trusted.
- **Authorization** determines whether an authenticated identity is permitted to perform an operation.
- **Policy** defines the rules and conditions under which these decisions are made.

This distinction allows authentication to remain consistent while applications define their own security requirements.

## Tenant and Device

Authentication also takes place within a context.

A **tenant** represents an isolation boundary within an application or system.

A **device** represents the client context associated with an authenticated interaction. It is not necessarily a physical device; it may represent a browser, an application installation, or another client environment.

UltimateAuth treats tenant and device context as first-class architectural concerns rather than features that must be added around authentication afterward.

## Bringing It All Together

Consider a user signing in to an application.

The user provides an identifier and a credential. The authentication authority establishes trust in the identity and issues the appropriate surrogates. Those surrogates are transported according to the application's configuration and validated during subsequent interactions.

Depending on the authentication mode, UltimateAuth may also maintain a server-managed lineage to govern authentication continuity.

The application can then make authorization decisions without requiring the user to repeatedly prove their identity.

The underlying mechanisms may differ, but the conceptual model remains the same.

## One Model, Different Applications

The purpose of these concepts is not to introduce more terminology for developers to memorize.

It is to make authentication easier to understand, configure, and reason about.

UltimateAuth aims to keep the developer experience simple without making the underlying security architecture simplistic. By separating concerns that have different responsibilities, it allows applications to evolve without requiring authentication to be redesigned each time.

You do not need to understand every internal mechanism to start using UltimateAuth. These concepts provide a foundation that becomes increasingly useful as your application grows.

## What's Next?

Explore how these concepts work together in the [Authentication Model](/docs/fundamentals/auth-model).
