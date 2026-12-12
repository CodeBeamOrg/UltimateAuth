---
title: Fundamentals Overview
order: 1
group: fundamentals
---

# Overview

This section explains how UltimateAuth works internally.

## One programming model, multiple authentication strategies

UltimateAuth separates how applications implement authentication from how authentication works internally.

Applications use a consistent set of APIs for authentication flows, identity management, credential management, and authorization.

The underlying authentication strategy can be selected through configuration.

UltimateAuth supports four authentication modes:

| Mode | Philosophy |
|---|---|
| PureOpaque | Minimalist authentication |
| Hybrid | General-purpose default |
| SemiHybrid | Performance tuning |
| PureJwt | Conventional JWT authentication |

Application profiles adapt the integration to the runtime environment.

Authentication modes adapt the underlying authentication architecture.

Flow-based authentication provides a consistent execution model across both.

Together, these abstractions allow authentication architecture to evolve with the application without requiring a different authentication programming model.

See [Authentication Modes](/docs/fundamentals/auth-modes)
and [Application Profiles](/docs/fundamentals/application-profiles).

## Section Order

If you are new, follow this order:

- Authentication Model
- Flow-Based Authentication
- Authentication Modes
- Application Profiles
- Runtime Architecture
- Request Lifecycle
