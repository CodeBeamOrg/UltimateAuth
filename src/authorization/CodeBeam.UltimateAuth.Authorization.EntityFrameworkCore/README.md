# UltimateAuth Authorization Entity Framework Core

The Entity Framework Core persistence provider for the [UltimateAuth](https://ultimateauth.com) authorization domain.

This package provides durable storage for authorization data and relationships.

## Key capabilities

- Role and permission persistence.
- Authorization assignment storage.
- Versioned persistence and concurrency handling.
- Role soft-delete, restore, and purge persistence.
- Integration with UltimateAuth's shared EF Core infrastructure.

## Usage

Use this package to persist UltimateAuth authorization data in an EF Core-compatible database.

It is typically included through `CodeBeam.UltimateAuth.EntityFrameworkCore.Bundle`, but can also be selected independently for custom persistence configurations.

## Installation & configuration

- [Real-World Setup](https://ultimateauth.com/docs/getting-started/real-world-setup)
- [Authorization Domain](https://ultimateauth.com/docs/plugin-domains/authorization)
- [Soft Delete Management](https://ultimateauth.com/docs/reliability/soft-delete-management)

## Resources

[Documentation](https://ultimateauth.com) · [GitHub](https://github.com/CodeBeamOrg/UltimateAuth)