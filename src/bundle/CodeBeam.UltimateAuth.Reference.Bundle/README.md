# UltimateAuth Reference Bundle

The reference implementation bundle of [UltimateAuth](https://ultimateauth.com), a modular, flow-based authentication framework for .NET.

This package combines UltimateAuth's reference domain implementations into a convenient package while keeping persistence independently configurable.

## What this package includes

- Reference user management services.
- Reference credential management services.
- Reference authorization management services.
- Shared dependencies required by the reference domain implementations.

## Usage

Use this package when adopting UltimateAuth's reference domain implementations while selecting or developing your own persistence providers.

For an integrated setup with built-in persistence, consider:

- `CodeBeam.UltimateAuth.InMemory.Bundle` for development and testing.
- `CodeBeam.UltimateAuth.EntityFrameworkCore.Bundle` for durable database-backed storage.

## Installation & configuration

- [UltimateAuth Ecosystem](https://ultimateauth.com/docs/getting-started/ecosystem)
- [Real-World Setup](https://ultimateauth.com/docs/getting-started/real-world-setup)
- [Plugin Domains](https://ultimateauth.com/docs/plugin-domains/overview)

## Resources

[Documentation](https://ultimateauth.com) · [GitHub](https://github.com/CodeBeamOrg/UltimateAuth)