# UltimateAuth Client

The platform-independent client engine of [UltimateAuth](https://ultimateauth.com), a modular, flow-based authentication framework for .NET.

UltimateAuth Client provides shared client-side authentication services, state management, and authentication lifecycle coordination independently of any specific UI framework or application platform.

## Key capabilities

- Login, logout, refresh, and PKCE operations.
- Authentication state and session management.
- Access token and refresh lifecycle coordination.
- Reactive and proactive authentication refresh.
- Client-side user, credential, identifier, and authorization services.
- Configurable client behavior.
- Extensible transport and storage abstractions.

## Usage

This package provides the shared foundation for UltimateAuth client integrations.

Application developers typically use a platform-specific adapter, such as `CodeBeam.UltimateAuth.Client.Blazor`, which includes this package transitively and provides the required platform integration.

Developers building custom platform adapters can use this package directly to integrate UltimateAuth with their own transport, storage, and authentication state implementations.

## Installation & configuration

- [Client SDK Overview](https://ultimateauth.com/docs/client-sdk/overview)
- [Client Authentication](https://ultimateauth.com/docs/client-sdk/authentication)
- [Automatic Refresh](https://ultimateauth.com/docs/client-sdk/automatic-refresh)
- [Client Configuration](https://ultimateauth.com/docs/configuration/client-options)

## Resources

[Documentation](https://ultimateauth.com) · [GitHub](https://github.com/CodeBeamOrg/UltimateAuth)