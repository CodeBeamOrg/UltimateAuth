---
title: Migration Guides
order: 1
group: migration
---

# Migration Guides

Keep your UltimateAuth applications up to date with clear, version-specific upgrade guidance.

UltimateAuth evaluates release compatibility using two independent dimensions: **Breaking Change Scope** and **Migration Impact**.

A release may introduce extensive architectural changes while requiring only minor adjustments to existing applications. Conversely, a small change to a frequently used public API may require significant developer attention.

## Version Migration Overview

| Version | Breaking Change Scope | Migration Impact | Migration Guide |
|---|---|---|---|
| **v0.3.0** (in development) | Limited for the changes documented so far | Low for existing event consumers | [View Guide](/docs/migration/v0.3.0) |
| **v0.2.1** | Limited | Low | [View Guide](/docs/migration/v0.2.1) |
| **v0.2.0** | Extensive | Medium | [View Guide](/docs/migration/v0.2.0) |
| **v0.1.4** | Limited | Low | [View Guide](/docs/migration/v0.1.4) |
| **v0.1.3** | None | None | Not required |
| **v0.1.2** | None | None | Not required |
| **v0.1.1** | Limited | Low | [View Guide](/docs/migration/v0.1.1) |
| **v0.1.0** | N/A | N/A | Initial stable release |

Individual preview and release candidate versions are not listed separately. Migration guidance and compatibility assessments for in-progress releases remain provisional until the stable release.

## Understanding Breaking Change Scope

Breaking Change Scope describes the breadth of compatibility changes introduced by a release.

| Scope | Meaning |
|---|---|
| **None** | No breaking changes are identified. |
| **Limited** | Breaking changes are concentrated within a specific API, contract, or feature. |
| **Moderate** | Breaking changes affect multiple APIs or related subsystems. |
| **Extensive** | Breaking changes span multiple architectural layers or major integration surfaces. |

Scope does not measure the number of changed files, lines of code, or newly introduced features.

Internal refactoring that preserves public contracts and observable behavior does not constitute a breaking change.

## Understanding Migration Impact

Migration Impact describes the expected effort and operational considerations involved in upgrading an existing application.

| Impact | Meaning |
|---|---|
| **None** | No application code or configuration changes are normally required. |
| **Low** | Localized adjustments or changes to specialized integrations may be required. |
| **Medium** | Common application APIs, configuration, integration behavior, or deployment procedures require attention. |
| **High** | Significant application changes or coordinated architectural, persistence, or operational migration is required. |

Migration Impact is assessed primarily from the perspective of applications using UltimateAuth's documented public APIs and built-in implementations.

Applications with custom infrastructure or specialized integrations may experience a higher migration impact.

## Compatibility Priorities

UltimateAuth prioritizes compatibility according to how directly an API or contract affects application developers.

### P1 — Application-Facing APIs

The highest compatibility priority.

Includes:

- Public client APIs.
- Authentication and management operations.
- Public UI components and their parameters.
- Application registration and integration entry points.
- Application-facing request and result contracts.

Changes to these surfaces may directly affect application code and developer workflows.

### P2 — Configuration and Integration Behavior

Includes:

- Public options and configuration properties.
- Configuration paths and default values.
- Authentication mode selection.
- Endpoint and transport contracts.
- Observable authentication and authorization behavior.

Changes to these surfaces may require configuration updates or affect applications without producing compilation errors.

### P3 — Extensibility and Infrastructure

Includes:

- Public extension interfaces.
- Custom domain service implementations.
- Persistence store contracts.
- Authentication providers and validators.
- Infrastructure-specific models and contracts.

These changes primarily affect developers extending or replacing UltimateAuth's built-in implementations.

### Internal Implementation

Internal implementation details are not assigned a public compatibility priority.

They may evolve without requiring application changes, provided documented public contracts and observable behavior remain compatible.

## How Migration Impact Is Assessed

Migration Impact considers:

- The compatibility priority of affected surfaces.
- How commonly those surfaces are used.
- The availability of compatible defaults or automatic migration behavior.
- The amount of application code and configuration requiring changes.
- Database schema and existing data compatibility.
- Deployment, authentication continuity, and security considerations.

A release with extensive changes to custom persistence interfaces may have a Low Migration Impact for standard applications.

A release with a limited change to a widely used client API may have a Medium or High Migration Impact.

Database migrations, credential invalidation, and other operational requirements may increase Migration Impact independently of API compatibility priorities.

Compatibility priorities guide engineering and migration decisions. They do not constitute an unconditional guarantee that a particular public surface will never change.

## How to Upgrade

1. Identify your currently installed UltimateAuth version.
2. Review every migration guide between your current and target versions.
3. Review application-facing API changes first.
4. Review configuration and behavioral changes.
5. Review custom integrations and persistence requirements, where applicable.
6. Update related UltimateAuth packages together.
7. Apply required database migrations and deployment changes.
8. Build and test your application.

Migration requirements are cumulative when skipping releases.

## Available Migration Guides

### [Migrating to v0.2.1](/docs/migration/v0.2.1)

**Impact: Low**

Improves authentication lifecycle consistency, refresh token rotation, JWT audience validation, cookie handling, and Resource API integration.

Most applications using the built-in UltimateAuth implementations require no application code changes.

Applications using custom session stores, custom cookie infrastructure or advanced Hub configurations should review the migration guide.

### [Migrating to v0.2.0](/docs/migration/v0.2.0)

**Impact: Medium**

Introduces PureJwt and SemiHybrid authentication modes, automatic token refresh, application profiles, unified surrogate transport, and soft delete management.

Existing applications should review breaking API changes, configuration updates, cryptographic key requirements, and authentication behavior changes.

Applications using persistent storage should review and apply the required database migrations. Custom integrations, storage providers, and authentication components may require additional changes.

### [Migrating to v0.1.4](/docs/migration/v0.1.4)

**Impact: Low**

Introduces antiforgery protection for cookie-based authentication flows, updates browser client integration, and changes selected session resolution and browser bridge interfaces.

Applications using the standard UltimateAuth browser client generally receive antiforgery handling automatically.

Custom HTTP clients, manually implemented browser bridges, and custom session resolvers should review the guide.

### [Migrating to v0.1.1](/docs/migration/v0.1.1)

**Impact: Low**

Introduces routing-level enforcement for `[UAuthAuthorize]` and updates the `UAuthComponentBase` lifecycle.

Most applications using the built-in `UAuthApp` router require no changes. Applications with custom routers, component lifecycle overrides, or specialized session requirements should review the guide.

## Release History

For complete release notes, bug fixes, and security updates, visit the [UltimateAuth GitHub Releases](https://github.com/CodeBeamOrg/UltimateAuth/releases) page.

Migration guides focus on changes developers must make to their applications. Release notes provide the complete history of changes in each version.

---

**Upgrading across multiple versions?** Start with the earliest version after your currently installed release and review each migration entry through your target version.