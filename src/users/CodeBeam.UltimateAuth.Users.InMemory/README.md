# UltimateAuth Users InMemory

The in-memory persistence provider for the [UltimateAuth](https://ultimateauth.com) user domain.

This package provides user management storage without requiring an external database.

## Key capabilities

- In-memory user and account lifecycle storage.
- User identifier and profile storage.
- Versioned persistence and concurrency handling.
- Soft-delete, restore, and purge operations.
- Integration with UltimateAuth user management services.

## Usage

Use this package for development, testing, demonstrations or temporary environments that do not require durable user data.

Stored data is not preserved across application restarts.

This package is typically included through `CodeBeam.UltimateAuth.InMemory.Bundle`.

## Installation & configuration

- [Quickstart](https://ultimateauth.com/docs/getting-started/quickstart)
- [Users Domain](https://ultimateauth.com/docs/plugin-domains/users)

## Resources

[Documentation](https://ultimateauth.com) · [GitHub](https://github.com/CodeBeamOrg/UltimateAuth)