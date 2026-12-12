# UltimateAuth Sessions Entity Framework Core

The Entity Framework Core session persistence provider of [UltimateAuth](https://ultimateauth.com).

This package provides durable storage for UltimateAuth's hierarchical authentication session model.

## Key capabilities

- Authentication root, session chain, and session persistence.
- Session lineage and lifecycle state management.
- Session revocation and rotation persistence.
- Transactional session store operations.
- Versioned persistence and concurrency handling.
- Integration with device-aware session management.

## Usage

Use this package when authentication sessions must be persisted in an EF Core-compatible database.

It is typically included through `CodeBeam.UltimateAuth.EntityFrameworkCore.Bundle`.

## Installation & configuration

- [Real-World Setup](https://ultimateauth.com/docs/getting-started/real-world-setup)
- [Authentication Model](https://ultimateauth.com/docs/fundamentals/auth-model)
- [Session Lifecycle](https://ultimateauth.com/docs/sessions-devices/session-lifecycle)
- [Device Limits](https://ultimateauth.com/docs/sessions-devices/device-limits)

## Resources

[Documentation](https://ultimateauth.com) · [GitHub](https://github.com/CodeBeamOrg/UltimateAuth)