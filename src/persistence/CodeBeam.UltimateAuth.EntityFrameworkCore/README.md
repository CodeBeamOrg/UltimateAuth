# UltimateAuth Entity Framework Core

The shared Entity Framework Core persistence infrastructure of [UltimateAuth](https://ultimateauth.com).

This package provides the common foundations used by UltimateAuth's EF Core-based domain persistence implementations.

## Key capabilities

- Shared EF Core persistence infrastructure.
- Common entity mapping and persistence conventions.
- Versioned persistence and concurrency infrastructure.
- Reusable persistence utilities.
- Integration foundations for domain-specific EF Core providers.

## Usage

This package is primarily intended for UltimateAuth persistence implementations and developers building custom EF Core integrations.

Application developers typically use `CodeBeam.UltimateAuth.EntityFrameworkCore.Bundle` or individual domain persistence packages, which include this package transitively.

Database-specific providers can be selected independently.

## Installation & configuration

- [Real-World Setup](https://ultimateauth.com/docs/getting-started/real-world-setup)
- [UltimateAuth Ecosystem](https://ultimateauth.com/docs/getting-started/ecosystem)
- [Soft Delete Management](https://ultimateauth.com/docs/reliability/soft-delete-management)

## Resources

[Documentation](https://ultimateauth.com) · [GitHub](https://github.com/CodeBeamOrg/UltimateAuth)