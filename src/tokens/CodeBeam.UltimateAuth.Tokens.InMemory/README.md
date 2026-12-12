# UltimateAuth Tokens InMemory

The in-memory token persistence provider of [UltimateAuth](https://ultimateauth.com).

This package provides storage for stateful authentication token records without requiring an external database.

## Key capabilities

- In-memory refresh token record storage.
- Token lifecycle and revocation state management.
- Refresh token rotation and replacement tracking.
- Refresh token chain management.
- Integration with authentication session lifecycles.

## Usage

Use this package for development, testing, demonstrations, or temporary authentication environments.

Stored token state is not preserved across application restarts.

This package is typically included through `CodeBeam.UltimateAuth.InMemory.Bundle`.

## Installation & configuration

- [Quickstart](https://ultimateauth.com/docs/getting-started/quickstart)
- [Refresh Flow](https://ultimateauth.com/docs/auth-flows/refresh-flow)
- [Refresh Rotation](https://ultimateauth.com/docs/security/refresh-rotation)

## Resources

[Documentation](https://ultimateauth.com) · [GitHub](https://github.com/CodeBeamOrg/UltimateAuth)