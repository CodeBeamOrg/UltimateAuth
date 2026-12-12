# UltimateAuth Entity Framework Core Bundle

An integrated database-backed authentication setup for [UltimateAuth](https://ultimateauth.com), a modular, flow-based authentication framework for .NET.

This package combines reference domain implementations and Entity Framework Core persistence providers for applications requiring durable authentication and identity data.

## What this package includes

- Reference user, credential, and authorization management implementations.
- EF Core authentication persistence.
- EF Core user, credential, and authorization persistence.
- EF Core session and token persistence.
- Shared EF Core infrastructure and persistence conventions.

## Usage

Use this package to build database-backed UltimateAuth applications without assembling individual domain and persistence packages manually.

Database-specific EF Core providers can be selected independently according to application requirements.

This bundle provides a foundation for applications requiring persistent authentication state, account management, session lifecycle management, and authorization data.

## Installation & configuration

- [Real-World Setup](https://ultimateauth.com/docs/getting-started/real-world-setup)
- [UltimateAuth Ecosystem](https://ultimateauth.com/docs/getting-started/ecosystem)
- [Server Configuration](https://ultimateauth.com/docs/configuration/server-options)
- [Soft Delete Management](https://ultimateauth.com/docs/reliability/soft-delete-management)

## Resources

[Documentation](https://ultimateauth.com) · [GitHub](https://github.com/CodeBeamOrg/UltimateAuth)