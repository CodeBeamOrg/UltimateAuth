# UltimateAuth Users Entity Framework Core

The Entity Framework Core persistence provider for the [UltimateAuth](https://ultimateauth.com) user domain.

This package provides durable storage implementations for UltimateAuth user management data using Entity Framework Core.

## Key capabilities

- User and account lifecycle persistence.
- User identifier and profile storage.
- Versioned persistence and concurrency handling.
- Soft-delete, restore, and purge persistence.
- Integration with UltimateAuth's shared EF Core infrastructure.

## Usage

Use this package when persisting UltimateAuth user management data in an EF Core-compatible database.

It is typically included through `CodeBeam.UltimateAuth.EntityFrameworkCore.Bundle`, but can also be selected independently for custom persistence configurations.

## Installation & configuration

- [Real-World Setup](https://ultimateauth.com/docs/getting-started/real-world-setup)
- [Users Domain](https://ultimateauth.com/docs/plugin-domains/users)
- [Soft Delete Management](https://ultimateauth.com/docs/reliability/soft-delete-management)

## Resources

[Documentation](https://ultimateauth.com) · [GitHub](https://github.com/CodeBeamOrg/UltimateAuth)