# UltimateAuth Tokens Entity Framework Core

The Entity Framework Core token persistence provider of [UltimateAuth](https://ultimateauth.com).

This package provides durable storage for stateful authentication token records used by UltimateAuth authentication flows.

## Key capabilities

- Refresh token record persistence.
- Token lifecycle and revocation state storage.
- Refresh token rotation and replacement tracking.
- Refresh token chain management.
- Integration with authentication session lifecycles.

## Usage

Use this package when authentication token state must be persisted in an EF Core-compatible database.

It is typically included through `CodeBeam.UltimateAuth.EntityFrameworkCore.Bundle`.

## Installation & configuration

- [Real-World Setup](https://ultimateauth.com/docs/getting-started/real-world-setup)
- [Refresh Flow](https://ultimateauth.com/docs/auth-flows/refresh-flow)
- [Refresh Rotation](https://ultimateauth.com/docs/security/refresh-rotation)
- [Token Security](https://ultimateauth.com/docs/security/token-security)

## Resources

[Documentation](https://ultimateauth.com) · [GitHub](https://github.com/CodeBeamOrg/UltimateAuth)