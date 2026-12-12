# UltimateAuth Sessions InMemory

The in-memory session persistence provider of [UltimateAuth](https://ultimateauth.com).

This package provides storage for UltimateAuth's hierarchical authentication session model without requiring an external database.

## Key capabilities

- In-memory authentication root, session chain, and session storage.
- Session lineage and lifecycle state management.
- Session revocation and rotation operations.
- Transactional session store operations.
- Versioned persistence and concurrency handling.
- Integration with device-aware session management.

## Usage

Use this package for development, testing, demonstrations, or temporary authentication environments.

Session data is not preserved across application restarts.

This package is typically included through `CodeBeam.UltimateAuth.InMemory.Bundle`.

## Installation & configuration

- [Quickstart](https://ultimateauth.com/docs/getting-started/quickstart)
- [Authentication Model](https://ultimateauth.com/docs/fundamentals/auth-model)
- [Session Lifecycle](https://ultimateauth.com/docs/sessions-devices/session-lifecycle)

## Resources

[Documentation](https://ultimateauth.com) · [GitHub](https://github.com/CodeBeamOrg/UltimateAuth)