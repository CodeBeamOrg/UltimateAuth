# UltimateAuth Server

The server-side authentication engine of [UltimateAuth](https://ultimateauth.com), a modular, flow-based authentication framework for .NET.

UltimateAuth Server orchestrates authentication flows, manages authentication lifecycles, and coordinates security policies and domain services within ASP.NET Core applications.

## Key capabilities

- Flow-based authentication and endpoint orchestration.
- Four authentication modes: PureOpaque, Hybrid, SemiHybrid, and PureJwt.
- Login, logout, refresh, and PKCE flows.
- Session, token, and device lifecycle management.
- Authentication and authorization enforcement.
- Configurable security policies and authentication behavior.
- Local authentication and centralized authentication server architectures.

## Usage

Use this package to build authentication-enabled ASP.NET Core applications, authentication servers, or protected resource APIs.

UltimateAuth Server provides the authentication engine and integrates the required domain abstractions. Domain implementations and persistence providers can be selected independently according to application requirements.

For a ready-to-use setup, UltimateAuth provides reference implementations and persistence bundles. Custom implementations can also be integrated through the available abstractions.

## Installation & configuration

- [Quickstart](https://ultimateauth.com/docs/getting-started/quickstart)
- [Real-World Setup](https://ultimateauth.com/docs/getting-started/real-world-setup)
- [Authentication Modes](https://ultimateauth.com/docs/fundamentals/auth-modes)
- [Server Configuration](https://ultimateauth.com/docs/configuration/server-options)

## Resources

[Documentation](https://ultimateauth.com) · [GitHub](https://github.com/CodeBeamOrg/UltimateAuth)