# UltimateAuth Credentials Entity Framework Core

The Entity Framework Core persistence provider for the [UltimateAuth](https://ultimateauth.com) credential domain.

This package provides durable storage for UltimateAuth credential records and their lifecycle state.

## Key capabilities

- Password credential persistence.
- Credential lifecycle and revocation state storage.
- Versioned persistence and concurrency handling.
- Soft-delete, restore, and purge persistence.
- Integration with UltimateAuth's shared EF Core infrastructure.

## Usage

Use this package to persist UltimateAuth credential data in an EF Core-compatible database.

It is typically included through `CodeBeam.UltimateAuth.EntityFrameworkCore.Bundle`, but can also be selected independently for custom persistence configurations.

## Installation & configuration

- [Real-World Setup](https://ultimateauth.com/docs/getting-started/real-world-setup)
- [Credentials Domain](https://ultimateauth.com/docs/plugin-domains/credentials)
- [Soft Delete Management](https://ultimateauth.com/docs/reliability/soft-delete-management)

## Resources

[Documentation](https://ultimateauth.com) · [GitHub](https://github.com/CodeBeamOrg/UltimateAuth)