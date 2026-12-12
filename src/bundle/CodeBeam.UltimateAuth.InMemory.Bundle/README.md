# UltimateAuth InMemory Bundle

An integrated in-memory authentication setup for [UltimateAuth](https://ultimateauth.com), a modular, flow-based authentication framework for .NET.

This package combines reference domain implementations and in-memory persistence providers, allowing developers to get started without configuring an external database.

## What this package includes

- Reference user, credential, and authorization management implementations.
- In-memory authentication persistence.
- In-memory user, credential, and authorization persistence.
- In-memory session and token persistence.
- Shared infrastructure required by the included implementations.

## Usage

Use this package for development, testing, quickstarts, demonstrations, and temporary authentication environments.

It provides a convenient starting point for exploring UltimateAuth's authentication flows and management capabilities.

Stored data is not preserved across application restarts. For applications requiring durable persistence, use `CodeBeam.UltimateAuth.EntityFrameworkCore.Bundle` or custom persistence providers.

## Installation & configuration

- [Quickstart](https://ultimateauth.com/docs/getting-started/quickstart)
- [UltimateAuth Ecosystem](https://ultimateauth.com/docs/getting-started/ecosystem)
- [Server Configuration](https://ultimateauth.com/docs/configuration/server-options)

## Resources

[Documentation](https://ultimateauth.com) · [GitHub](https://github.com/CodeBeamOrg/UltimateAuth)