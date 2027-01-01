---
title: Soft Delete Management
order: 1
group: reliability
---

# Soft Delete Management

## Overview

Deleting identity data is rarely an isolated operation. Users, credentials, identifiers, profiles, roles, and authentication data are interconnected, and immediately removing an entity can cause irreversible data loss or break existing relationships.

UltimateAuth addresses this through a standardized soft-delete model. Deletion removes an entity from normal operation without immediately destroying its underlying data, allowing authorized recovery when appropriate.

The design separates three responsibilities:

- **Delete** removes an entity from normal operation.
- **Restore** returns a deleted entity to operation without recreating it.
- **Purge** permanently removes an entity and its applicable dependent data.

This separation makes destructive operations explicit, preserves recoverability, and prevents accidental data loss without compromising authentication security.

## Lifecycle Model

UltimateAuth distinguishes deletion state from an entity's business state.

An entity may be active, suspended, disabled, or otherwise restricted independently of whether it has been deleted.

Soft deletion is not an additional account status. It is a separate lifecycle condition represented by `DeletedAt` and exposed through `IsDeleted`.

```mermaid
stateDiagram-v2
    state "Not Deleted" as Existing
    state "Soft Deleted" as Deleted
    state "Permanently Removed" as Purged

    Existing --> Deleted: Delete
    Deleted --> Existing: Restore
    Deleted --> Purged: Purge
```

| Operation | Data retained | Reversible |
|---|---|---|
| Delete | Yes | Yes |
| Restore | Yes | Can be deleted again |
| Purge | No | No |

An entity must be soft-deleted before it becomes eligible for purging.

## Supported Domains

UltimateAuth applies a common lifecycle model across its built-in identity domains.

| Entity | Delete | Restore | Purge |
|---|---|---|---|
| User | Yes | Yes | Yes |
| User Identifier | Yes | Yes | Yes |
| User Profile | Yes | Yes | Yes |
| Credential | Yes | Yes | Yes |
| Role | Yes | Yes | Yes |

Individual domains may impose additional restrictions based on their responsibilities and invariants.

For example, the default user profile cannot be deleted or purged.

The shared lifecycle model does not mean that every entity has identical deletion consequences. Each domain remains responsible for preserving its own integrity and security requirements.

## Delete

Delete marks an entity as deleted while retaining the data required for potential restoration.

A deleted entity:

- Is excluded from normal queries by default.
- Cannot participate in normal operations where an available entity is required.
- Cannot be modified through ordinary update operations.
- Retains its identity and applicable relationships.
- Remains eligible for restoration.

Deletion is not intended to be used as a replacement for suspension, credential revocation, or session termination.

### Preserving Business State

Soft deletion does not overwrite an entity's existing business state.

For example, deleting a suspended user does not change the user's underlying status to active or replace it with a deleted status.

```mermaid
stateDiagram-v2
    state "Suspended User" as S
    state "Suspended and Soft-deleted" as D

    S --> D: Delete
    D --> S: Restore
```

This allows restoration to preserve the original state rather than silently granting capabilities that the entity did not previously have.

Applications should evaluate deletion state separately from business status.

## Restore

Restore removes the deletion marker from an existing entity.

It does not create a replacement entity, generate a new identity, or reset the entity to its initial state.

Where applicable, existing identifiers, profile data, role assignments, and other retained relationships remain associated with the original entity.

### Restoration Is Conditional

```mermaid
flowchart TD
    A[Restore Request]
    A --> B{Entity Is Deleted?}

    B -->|No| C[Reject Operation]
    B -->|Yes| D{Domain Constraints Satisfied?}

    D -->|No| E[Reject Restoration]
    D -->|Yes| F[Remove Deletion Marker]

    F --> G[Preserve Existing Business State]
```

A deleted entity is not guaranteed to be restorable under every condition.

Other entities or relationships may have changed while it was deleted. UltimateAuth validates applicable domain constraints before allowing restoration.

For example, if restoring a previously primary identifier would conflict with an existing primary identifier, the restoration must not silently replace the current primary identifier.

The operation is rejected until the conflict is resolved.

**Restore preserves existing state. It does not automatically repair, replace, or override conflicting state.**

### Restoration Is Not Reactivation

Restoring an entity does not necessarily make it operational.

A restored user may remain suspended. A restored credential may remain revoked. A restored entity may still be restricted by its owner or by applicable access policies.

Restoration removes the deletion condition only. Other restrictions continue to apply.

## Purge

```mermaid
flowchart TD
    A[Purge Request]
    A --> B{Entity Is Deleted?}

    B -->|No| R[Reject Purge]
    B -->|Yes| C{Minimum Purge Age Elapsed?}

    C -->|No| R
    C -->|Yes| D{Authorized and Constraints Satisfied?}

    D -->|No| R
    D -->|Yes| P[Permanent Removal]
```

Purge permanently removes a previously deleted entity and the dependent data covered by its domain-specific purge operation.

Unlike Delete, Purge is irreversible.

UltimateAuth intentionally separates permanent removal from ordinary deletion to make destructive intent explicit.

Before purging an entity, the applicable requirements must be satisfied:

- The entity must already be deleted.
- The minimum purge age must have elapsed.
- The caller must be authorized to perform the operation.
- Applicable domain constraints must be satisfied.

Purging a user may affect multiple identity domains. Applications should therefore treat user purging as a destructive account-level operation rather than a simple record deletion.

### Minimum Purge Age

UltimateAuth provides a configurable minimum period between deletion and permanent removal.

The default minimum purge age is **7 days**.

This creates a recovery window during which an accidentally deleted entity may still be restored.

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.SoftDelete.MinimumPurgeAge = TimeSpan.FromDays(7);
});
```

Applications may adjust this period according to their operational requirements.

For example, a development environment may use a shorter period to make lifecycle behavior easier to test:

```csharp
options.SoftDelete.MinimumPurgeAge = TimeSpan.FromSeconds(30);
```

The minimum purge age is an eligibility condition, not a scheduled deletion time.

An entity does not disappear automatically when this period expires. It simply becomes eligible for an authorized purge operation.

### Minimum Purge Age vs. Data Retention

These concepts serve different purposes.

| Concept | Responsibility |
|---|---|
| Minimum purge age | Determines the earliest time an entity may be purged |
| Data retention policy | Determines how long data should be retained |
| Cleanup process | Determines when eligible data is actually removed |

Configuring a minimum purge age does not configure automatic cleanup or establish a complete data retention policy.

Scheduled cleanup and automated retention management are separate concerns.

## Delete vs. Revoke

Delete and Revoke represent fundamentally different intentions.

Delete is a reversible lifecycle operation.

Revoke is a security operation that invalidates authentication-related capabilities and is not reversed by restoring a deleted entity.

For example:

- Deleting a credential removes it from normal use.
- Restoring that credential removes its deletion marker.
- Revoking a credential invalidates its authentication capability.
- Restoring a revoked and deleted credential does not undo its revocation.

The same principle applies to authentication data invalidated as a consequence of account deletion.

**Recovering identity data must not recover previously invalidated authentication authority.**

Applications should use revocation when the intention is to invalidate authentication capabilities, and deletion when the intention is to remove an entity from normal operation while retaining recoverability.

## Authentication and Account Deletion

Deleting a user is more than hiding an account from a query.

A deleted account must no longer be eligible for normal authentication. Account deletion also invalidates applicable server-managed authentication state.

Restoring the account does not restore its previously revoked sessions or refresh-token chains.

```mermaid
flowchart TD
    A[Authenticated User]
    A --> B[Delete Account]
    B --> C[Account Unavailable]
    C --> D[Invalidate Applicable Server-managed Authentication State]

    D --> E[Restore Account]
    E --> F[Preserve Existing Business Restrictions]
    F --> G{Eligible to Authenticate?}

    G -->|Yes| H[New Authentication Required]
    G -->|No| I[Authentication Remains Restricted]
```

### Authentication Mode Considerations

UltimateAuth supports both stateful and stateless authentication models.

The visibility of account deletion to a resource server depends on how authentication is validated.

| Authentication mode | Deletion visibility |
|---|---|
| PureOpaque | Server-side session validation observes invalidated authentication state |
| Hybrid | Authoritative session validation observes invalidated authentication state |
| SemiHybrid | Authoritative validation observes invalidation; standard stateless validation may continue accepting an issued access token until expiration |
| PureJwt | Stateless validation may continue accepting an issued access token until expiration |

A self-contained access token cannot be retroactively changed after issuance.

Applications requiring immediate enforcement of account lifecycle changes must use an authentication mode or validation requirement that consults authoritative server-side state.

Short access-token lifetimes can reduce the exposure window when stateless validation is used.

See [Authentication Modes](/docs/fundamentals/auth-modes) for the architectural differences between authentication modes.

## Reserved Values and Relationships

Soft deletion preserves more than the entity's primary key.

Where required by domain constraints, values belonging to deleted entities remain reserved until permanent removal.

Examples include:

- User identifier values.
- Role names.
- Profile keys within their applicable scope.

Deleting an entity does not necessarily make its unique values available for immediate reuse.

This is intentional.

If a deleted identifier could immediately be assigned to another user, restoring the original identifier could create ownership conflicts. Similar problems arise with role names and profile keys.

UltimateAuth favors predictable recovery and identity integrity over immediate reuse of deleted values.

### Role Assignments

Deleting a role does not mean that its existing assignments must be permanently removed.

Assignments may be retained while the role is deleted, but the deleted role must not contribute to effective authorization.

Restoring the role allows its retained assignments to participate in authorization again, subject to applicable policies and entity availability.

Purging the role permanently removes the role and its applicable assignments.

Administrators should distinguish between deleting a role and removing a role assignment from a specific user.

### Capacity Management

Applications implementing quotas or resource limits should decide explicitly whether deleted entities continue to consume capacity.

For example, a sandbox application may retain deleted users within its membership quota until they are purged.

Otherwise, users could repeatedly delete and create entities, accumulate recoverable records, and potentially exceed the intended capacity through restoration.

This is an application-level policy rather than a universal UltimateAuth quota rule.

## Querying Deleted Entities

Normal queries exclude deleted entities by default.

Supported query contracts expose `SoftDeleteFilter` to allow explicit selection of deletion state.

| Filter | Behavior |
|---|---|
| `ExcludeDeleted` | Returns entities that are not deleted |
| `OnlyDeleted` | Returns only deleted entities |
| `IncludeDeleted` | Returns both deleted and non-deleted entities |

For example:

```csharp
var query = new UserQuery
{
    PageSize = 20,
    DeletionFilter = SoftDeleteFilter.OnlyDeleted
};
```

This allows administrative applications to implement dedicated recovery views without exposing deleted entities in normal management workflows.

### Deletion State and Business Status

When displaying entities, applications should not rely exclusively on their business status.

A user may have an `Active` status while also being soft-deleted.

```csharp
var displayStatus = user.IsDeleted
    ? "Deleted"
    : user.Status.ToString();
```

Similarly, filtering by active business status is not a substitute for filtering by deletion state.

When calculating effective availability, both conditions must be considered.

### Query Visibility Is Not Authorization

Including deleted entities in a query does not grant permission to restore or purge them.

Query filters control which records are selected. Access policies determine whether the caller is permitted to access those records or perform lifecycle operations.

## Authorization

Delete, Restore, and Purge are distinct operations with distinct authorization requirements.

Permission to delete an entity does not automatically imply permission to restore or permanently remove it.

Applications can use UltimateAuth's authorization and access-policy mechanisms to enforce different responsibilities for each operation.

For example:

| Responsibility | Example authorization policy |
|---|---|
| Ordinary account management | Allow Delete |
| Recovery administration | Allow Restore |
| Permanent data removal | Allow Purge only for privileged administrators |

Self-service and administrative operations may expose different lifecycle capabilities.

Applications should not assume that every administrative lifecycle operation has an equivalent self-service endpoint.

See [Authorization Pipeline](/docs/security/authorization-pipeline) for details about operation-level authorization.

## Concurrency and Lifecycle Consistency

Identity operations may overlap.

A user may be deleted while a login, token refresh, or session rotation is already in progress.

Checking account availability only at the beginning of an authentication operation is insufficient. The account's lifecycle state may change before authentication data is committed.

UltimateAuth's built-in lifecycle and authentication coordination is designed to prevent stale authentication operations from establishing new valid authentication state after an incompatible account lifecycle change.

Applications can observe completed account soft deletion, restoration, and purge through [Security Events](/docs/security/security-events).

For example:

```mermaid
sequenceDiagram
    participant L as Login Flow
    participant D as Account Lifecycle
    participant S as Authentication State

    L->>L: Verify Credentials
    D->>S: Delete Account
    S-->>D: Lifecycle Change Committed

    L->>S: Finalize Authentication
    S-->>L: Authentication State Changed

    L->>L: Reject Stale Authentication
```

Lifecycle operations must also preserve domain invariants when concurrent changes affect the same entity.

Applications implementing custom stores or authentication flows must preserve the lifecycle, concurrency, and transaction contracts required by UltimateAuth.

A custom implementation that ignores deletion state or concurrency requirements may weaken these guarantees.

## Custom Domain Implementations

UltimateAuth uses shared soft-delete contracts to standardize lifecycle behavior across participating entities.

Custom implementations must preserve the distinction between:

- Entity identity.
- Business state.
- Deletion state.
- Security revocation.
- Permanent removal.

Implementing a deletion marker alone is not sufficient to provide complete soft-delete behavior.

Queries, mutation guards, restoration validation, dependency management, and concurrency handling must remain consistent with the entity's lifecycle state.

Custom stores must also respect the lifecycle semantics expected by the services that consume them.

## Management UI Recommendations

Administrative applications should make the difference between Delete and Purge visible to users.

A practical management interface can provide three query views:

- Not Deleted
- Deleted
- All

For non-deleted entities, expose the applicable ordinary management and Delete operations.

For deleted entities, expose Restore and Purge where authorized, rather than ordinary mutation operations.

Purge should require explicit confirmation that the operation is permanent.

Applications should also communicate when an entity is not yet eligible for purging because the minimum purge age has not elapsed.

Avoid presenting Delete as permanent removal or Restore as unconditional reactivation.

## Operational Considerations

Soft deletion provides recoverability within the identity system, but it is not a replacement for database backups, disaster recovery, or a complete data retention strategy.

Applications should consider the following:

- Deleted entities continue to occupy storage until purged.
- Reserved values may remain unavailable while their entities are deleted.
- Restored entities may still be restricted by business state or access policies.
- Revoked authentication data is not recovered through restoration.
- Stateless access tokens may remain valid until expiration.
- Purge eligibility does not trigger automatic cleanup.
- Permanent removal from the operational store does not necessarily remove copies from backups, external systems, or independent audit records.

UltimateAuth separates recoverable deletion from permanent removal so applications can make destructive operations deliberate, predictable, and appropriately authorized.
