---
title: "Why Authentication in Blazor Is Still More Complicated Than It Should Be"
slug: why-authentication-in-blazor-is-still-more-complicated-than-it-should-be
description: "Exploring interactive login, authentication state, and the architectural gap between Blazor and modern authentication systems."
author: mehmet-can-karagoz
publishedAt: 2026-12-24
category: Engineering
tags:
  - Authentication
  - Blazor
  - Architecture
draft: false
---

*Author's note: I am the creator and maintainer of UltimateAuth, an open-source authentication framework for .NET. This article explores the engineering challenges that motivated its development and the architectural principles behind it.*

## The Promise of Blazor

One of the most compelling aspects of Blazor is its unified approach to application development. Developers can build rich, interactive user interfaces using C# and a consistent component model, without maintaining entirely separate frontend and backend technology stacks.

With the introduction of Blazor Web Apps in .NET 8, this flexibility became even more powerful. Static server-side rendering, Interactive Server, Interactive WebAssembly, and Interactive Auto allow developers to choose how different parts of an application are rendered and executed while working within the same framework. [1]

This is an important architectural achievement. Rendering decisions can increasingly be driven by application requirements rather than by the limitations of the UI framework.

However, when it comes to authentication, the developer experience is not always equally unified. Differences in execution environments, communication mechanisms, and state management can introduce additional responsibilities that developers must handle themselves.

This raises a fundamental question: if Blazor provides a common programming model across different rendering environments, why is achieving a similarly consistent authentication experience still so challenging?

To understand this gap, let's start with something seemingly simple: signing a user in.

The examples in this article focus primarily on Interactive Server using ASP.NET Core 11 and, where applicable, UltimateAuth 0.2.0. The underlying architectural challenges also apply to earlier versions of Blazor Web Apps.

## When a Simple Login Becomes Complicated

Imagine building an interactive Blazor application. Your components communicate with each other, your UI responds to user actions, and navigation feels seamless. Everything works as expected.

Now you want to add a login dialog.

Instead of redirecting users to a separate login page, you want them to sign in without leaving their current context. Perhaps they are browsing products, filling out a form, or attempting to access a feature that requires authentication.

This is a fairly ordinary requirement in modern web applications.

As a Blazor developer using ASP.NET Core Identity, your first instinct might be to write something like this inside an Interactive Server component:

```razor
@rendermode InteractiveServer
@inject SignInManager<ApplicationUser> SignInManager

<button @onclick="LoginAsync">Sign in</button>

@code {
    private async Task LoginAsync()
    {
        var result = await SignInManager.PasswordSignInAsync(
            username,
            password,
            isPersistent: false,
            lockoutOnFailure: true);
    }
}
```

*This and subsequent component examples are abbreviated to focus on authentication behavior. Credential input declarations, namespace imports, and application setup are omitted where they are not directly relevant.*

The code looks natural. Inject a service, handle a user interaction, and perform an asynchronous operation. This is how we write many other features in Blazor.

However, with the standard cookie-based Identity setup, a successful credential validation followed by an attempt to issue an authentication cookie from an interactive event can result in a familiar exception:

```text
System.InvalidOperationException:
Headers are read-only, response has already started.
```

The problem is not necessarily your login logic or the credentials provided by the user. The authentication operation requires an HTTP response whose headers can still be modified, something an interactive component event does not provide.

Microsoft explicitly acknowledges the interactivity limitation of the Identity components provided with the Blazor Web App template:

> Note that the Identity components themselves don't support interactivity. [2]

This explains why these components use static server-side rendering, even when the rest of the application is interactive.

### Real Developer Experiences

This is not merely a hypothetical scenario.

In April 2025, a developer raised this problem in the ASP.NET Core GitHub repository. They wanted to display a login form inside a modal in an Interactive Auto application, without refreshing the page. Calling `SignInManager.SignIn` resulted in the same read-only headers exception. [3]

The response from the ASP.NET Core team suggested moving part of the sign-in logic from the interactive component to minimal API endpoints.

This was not an isolated report. In a separate GitHub issue in 2024, an ASP.NET Core team member explained the same architectural limitation and suggested performing the sign-in operation through a browser-initiated HTTP request to a dedicated endpoint. [14]

Similar integration questions continued to appear in later versions of Blazor. In 2026, a developer working with .NET 10 encountered difficulties when attempting to use the Identity login page interactively. The recommended approach was to preserve static rendering for the Account components while allowing the rest of the application to remain interactive. [15]

These reports illustrate how the same architectural boundary can surface in different application scenarios and across different framework versions.

This is a technically valid solution. Authentication can be performed through a separate HTTP request initiated by the browser, allowing the server to issue the authentication cookie through a proper HTTP response.

Developers do not necessarily need to implement such an endpoint themselves. ASP.NET Core Identity already provides API endpoints through `MapIdentityApi<TUser>()`, including a login endpoint that supports cookie-based authentication. [8]

For example, an application with the appropriate Identity services configured can expose these endpoints using:

```csharp
app.MapIdentityApi<ApplicationUser>();
```

A browser can then establish cookie-based authentication by sending a `POST /login?useCookies=true` request to the mapped endpoint.

However, exposing an authentication endpoint and integrating it into an interactive Blazor experience are different responsibilities.

The application still needs to consider:

- Initiating the authentication request through the appropriate browser communication mechanism.
- Handling authentication responses and errors.
- Applying appropriate security protections to authentication requests.
- Synchronizing the authenticated user's state with the Blazor application.
- Ensuring that subsequent protected operations use the intended authenticated identity.

Depending on the application's rendering model and authentication strategy, developers may also need to manage navigation, circuit reinitialization, or client-side authentication state updates.

### A Gap in the Developer Experience

Blazor and ASP.NET Core Identity have different responsibilities. Blazor is primarily a UI framework, while Identity provides user and identity management capabilities built around ASP.NET Core's authentication infrastructure.

Neither framework is necessarily failing at its intended purpose.

There are also deliberate design considerations behind the existing approach. In a discussion about supporting static pages within globally interactive Blazor applications, the ASP.NET Core team highlighted the importance of ensuring that the supplied authentication components can function even when JavaScript is unavailable. [16]

This is a legitimate requirement for a general-purpose framework. However, applications that intentionally rely on interactivity may have different requirements for their authentication experience.

Yet, from the application developer's perspective, a gap remains between them. The component model encourages interactive, reusable UI development, while authentication operations can require developers to step outside that model and manage the underlying communication boundaries themselves.

The issue is not that Blazor cannot support interactive authentication. It can.

The issue is that achieving a cohesive interactive authentication experience can require an additional integration layer.

## Understanding the Architectural Friction

The difficulties surrounding interactive authentication in Blazor emerge from the architectural boundaries between the UI framework and the underlying authentication infrastructure.

Understanding these boundaries helps explain why an apparently simple authentication operation can require additional integration work.

### The HTTP Request and the Interactive Circuit

Traditional cookie-based authentication relies on the HTTP request-response model. When a user successfully signs in, the server issues an authentication cookie through the `Set-Cookie` response header. The browser stores that cookie and includes it in subsequent applicable requests.

Interactive Server components operate differently. Once an interactive circuit has been established, component events are communicated through a persistent SignalR connection rather than through individual HTTP requests initiated by the browser.

Calling an authentication service from a component event does not create a new HTTP response through which an authentication cookie can be issued.

Microsoft's documentation explicitly describes this limitation when discussing `HttpContext` and operations such as `PasswordSignInAsync`. [4]

This reflects a fundamental difference between HTTP-based authentication and persistent interactive connections.

The opportunity lies in how these differences are handled and how much of that responsibility is exposed to application developers.

### Authentication and Authentication State Are Different Things

Another source of complexity is the distinction between authenticating a user and representing that user's authentication state within the application.

Blazor provides `AuthenticationStateProvider`, a useful abstraction that allows components to access the current authentication state and react to changes.

However, an authentication state provider is not, by itself, a complete authentication system.

Issuing a cookie, validating an access token, establishing an authenticated session, and updating the identity observed by interactive components are related but distinct operations.

For example, successfully issuing an authentication cookie does not automatically replace the identity associated with an already established server-side circuit. Similarly, notifying components of an authentication state change does not, by itself, establish an authenticated session on the server or replace the principal associated with the underlying connection.

Consider a successful login performed through a separate browser HTTP request:

1. The authentication endpoint validates the credentials and issues an authentication cookie.
2. The browser stores the cookie.
3. The existing interactive circuit may still retain its original connection identity.
4. The application's authentication state must be updated or re-established as appropriate.
5. Subsequent protected operations must independently enforce authentication and authorization.

A UI that displays an authenticated user is not sufficient evidence that every subsequent server-side operation will execute under that user's identity.

Blazor provides mechanisms for representing, propagating, and revalidating authentication state. ASP.NET Core Identity also provides security-stamp validation and revalidation mechanisms in applicable configurations.

The distinction becomes particularly important when an application is open in multiple browser tabs.

In 2024, a developer using Blazor with OpenID Connect reported that signing out in one browser tab did not immediately terminate the authenticated state of an existing interactive circuit in another tab. [17]

Another developer raised a related concern about keeping authentication state synchronized when switching accounts across browser tabs. [18]

The distinction also applies in the opposite direction. In 2025, a developer reported that invalidating authentication state through the server-side revalidation mechanism did not itself remove the browser's authentication cookie. [19]

These scenarios illustrate that browser credentials, connection identities, and application-visible authentication state have related but distinct lifecycles.

### Progress in .NET 11

It is important to recognize that these integration challenges are not being ignored by the framework.

.NET 11 introduces authentication refresh capabilities for SignalR connections and corresponding integration with Blazor's Interactive Server circuits. This allows supported authentication refresh operations to propagate an updated principal to an existing circuit without necessarily requiring a reconnection. [20]

This is a meaningful improvement for long-lived interactive applications, particularly when authentication credentials need to be renewed while a connection remains active.

However, refreshing the authentication of an existing connection is not equivalent to establishing a new authenticated session, switching to a different user identity, or issuing an authentication cookie directly from a component event.

These operations still have their own communication boundaries and security requirements.

The remaining challenge is coordinating these mechanisms with the broader authentication lifecycle.

### The Cost of Rendering Flexibility

Multiple render modes add another dimension to this problem.

| Render mode | Authentication considerations |
|---|---|
| Static SSR | Authentication operates within the conventional HTTP request-response lifecycle. |
| Interactive Server | Authentication must account for persistent circuits and browser-mediated cookie operations. |
| Interactive WebAssembly | Authentication operations requiring server-side services must cross the client-server boundary. |
| Interactive Auto | Authentication integration must accommodate components that may execute on the server or in the browser on different visits. |

Interactive Auto does not migrate an already running server-side component into WebAssembly. Instead, it can initially use Interactive Server while the client bundle becomes available and use Interactive WebAssembly on subsequent visits. [1]

These differences are also recognized outside the Microsoft ecosystem.

In his 2024 article *Add Auth0 Authentication to Blazor Web Apps*, Andrea Chiarelli discusses the additional complexity introduced by Blazor's rendering flexibility in the context of integrating Auth0, particularly when supporting Interactive Auto. [5]

Although the underlying architectural differences are necessary, they do not necessarily need to be reflected in every application-level authentication operation.

From a developer's perspective, signing in, signing out, or retrieving the current user's identity should remain conceptually the same, regardless of where a component executes.

The implementation may differ. The security requirements may differ. But the application-facing programming model does not always have to differ with them.

And rendering is only one part of the challenge. Even after authentication has been successfully integrated into a Blazor application, developers still face a broader question: what should a modern authentication system actually provide?

## Authentication Is More Than Signing In

Suppose we have successfully solved the interactive login problem. Users can sign in from interactive components, authentication state is synchronized correctly, and the application works across its intended render modes.

Have we solved the authentication problem?

For many modern applications, this is only the beginning.

A successful sign-in establishes an authenticated identity, but the application must continue to manage that identity throughout its lifetime. As the application grows, so does the set of authentication-related requirements.

### Flexible Login Identifiers

Consider a user who wants to sign in using either a username or an email address. Later, the application introduces phone numbers as another login option.

From the user's perspective, these are simply different ways of identifying the same account. From the application's perspective, however, they introduce additional responsibilities: identifier resolution, normalization, uniqueness, verification, and login eligibility.

Should adding another supported identifier require changes to the application's login logic? Or should it be a configurable capability of the authentication system?

Identifier support should also be distinguished from credential verification. Allowing a phone number to identify an account during password authentication does not necessarily imply that ownership of that number has been verified or that passwordless phone authentication is available.

### Sessions and Devices

Imagine a user opening their account settings and seeing the following:

| Device | Last active | Status |
|---|---|---|
| Windows · Chrome | Now | Current session |
| iPhone · Safari | 2 hours ago | Active |
| MacBook · Firefox | 3 days ago | Active |

The user notices an unfamiliar session and decides to terminate it.

This is a familiar experience in modern applications. However, implementing it requires considerably more than issuing and validating authentication cookies or tokens.

The application needs a way to represent individual sessions, associate them with users and client information, track their lifecycle, and enforce revocation.

OWASP's Session Management Cheat Sheet recommends providing users with visibility into their active sessions and the ability to terminate them remotely. [6]

Other requirements may follow naturally:

- Limiting the number of concurrent sessions or active devices.
- Signing out from all other devices.
- Revoking sessions after a password change.
- Enforcing inactivity and absolute expiration policies.

These are not merely convenience features. They can directly affect the security of an authenticated account.

However, their guarantees depend on the authentication architecture. Revoking server-side session state and immediately invalidating an independently validated access token are not necessarily equivalent operations.

### Protecting Authentication Operations

Authentication endpoints are particularly sensitive to automated abuse.

Account lockout, rate limiting, and credential verification policies all contribute to protecting these operations, but they address different concerns.

ASP.NET Core Identity already provides configurable account lockout policies. [7] ASP.NET Core also provides general-purpose rate-limiting middleware that can be applied to endpoints using configurable policies. [13]

These are valuable building blocks.

An authentication system must also consider how these protections interact. A login attempt, a password reset request, and a token refresh operation may require different policies, potentially considering the operation, account, client, or network.

The challenge is not simply making these mechanisms available. It is integrating them into a coherent authentication lifecycle.

### Maintaining Authentication Over Time

Authentication also introduces responsibilities that are less visible to the user.

In a token-based application, an access token may expire while the user is actively working. Ideally, the application renews its authentication without unnecessarily interrupting the user's experience.

ASP.NET Core Identity provides a refresh endpoint for its built-in proprietary bearer tokens, which are distinct from JWTs. [8]

But having a refresh endpoint and having a coordinated client-side refresh mechanism are two different things.

Consider what happens when several requests are sent concurrently just as an access token expires.

Should every request initiate its own refresh operation? Should they wait for a shared refresh result? What happens if renewal fails, or if the underlying session has been revoked?

These questions involve concurrency, state consistency, error recovery, and security.

In Blazor, they also involve keeping the application's authentication state aligned with the actual authentication lifecycle.

### From Authentication Primitives to Authentication Capabilities

Not every application needs every authentication feature. A small internal application may have very different requirements from a public-facing service with thousands of users.

However, as those requirements evolve, developers should ideally be able to adopt additional authentication capabilities without repeatedly redesigning their application's authentication infrastructure.

This is the distinction between providing the building blocks of authentication and providing a cohesive authentication experience.

It brings us to a more fundamental architectural question: where should authentication complexity live?

## Where Should Authentication Complexity Live?

In his influential paper *No Silver Bullet — Essence and Accidents of Software Engineering*, first published in 1986, Frederick P. Brooks distinguishes between two kinds of difficulty in software development: those inherent in the problem itself and those arising from the way we implement its solution. [9]

This distinction provides a useful perspective on authentication.

Authentication is inherently complex. Credentials must be protected, identities must be verified, tokens must be validated, and security boundaries must be respected. No framework can eliminate these responsibilities without compromising the very purpose of authentication.

But not every difficulty encountered by an application developer is inherent to the authentication problem.

Consider the distinction between defining a security policy and implementing the mechanism that enforces it.

An application developer may decide that a user should be allowed no more than three active client devices. This is an application-level decision. Ensuring that the limit is enforced correctly, even when multiple authentication requests arrive concurrently, is a different engineering responsibility.

### Separating Policy from Mechanism

A well-designed authentication abstraction should allow developers to express their requirements without necessarily implementing the underlying mechanisms themselves.

| Application-level decision | Underlying mechanism |
|---|---|
| Which identifiers can users sign in with? | Identifier resolution and verification |
| How many active devices should a user have? | Device identification, session tracking, and consistent limit enforcement |
| When should a session expire? | Session lifecycle and expiration management |
| How should authentication requests be limited? | Rate limiting and request accounting |
| When should authentication be renewed? | Token refresh and concurrent request coordination |

This separation is not merely theoretical. Existing authentication products already demonstrate how responsibilities such as session revocation, concurrent session limits, and authentication-specific rate limiting can be exposed through dedicated APIs or configuration rather than implemented independently by every application. [10] [11] [12]

These products have different architectures and deployment models. The important observation is not that one product is necessarily better than another, but that these capabilities can be provided at a higher level of abstraction.

### Abstraction Is Not the Absence of Complexity

Moving complexity into a framework does not make it disappear.

The framework must still handle concurrency, persistence, communication boundaries, security policies, and failure scenarios. Building a reusable authentication framework may require addressing more scenarios than implementing authentication for a single application.

The difference is that this engineering effort can be shared across applications rather than repeated within each one.

There is also an important limitation: abstraction must not come at the expense of transparency.

Developers still need to understand the security guarantees of their authentication system, configure it appropriately, and retain control over application-specific decisions.

Blazor already demonstrates the value of managing complexity at an appropriate architectural layer. Developers do not need to implement a component rendering engine or a real-time communication protocol to build an interactive interface.

I believe the same principle can be applied to authentication integration.

The question is not whether authentication is complex.

The question is where that complexity should live.

## What Should Blazor Developers Expect from Authentication?

I believe a better authentication developer experience in Blazor should be built around six fundamental principles:

- **Native interactivity.** Authentication operations should integrate naturally with Blazor's interactive component model, without forcing developers to abandon their preferred UI patterns.

- **Rendering independence.** Application-facing authentication APIs should remain consistent across supported rendering environments wherever possible, while respecting their different execution models and security boundaries.

- **Architectural flexibility.** Choosing between cookies and bearer tokens, or between stateful and stateless authentication models, should primarily be an architectural and configuration decision rather than a reason to rewrite application logic.

- **Unified lifecycle management.** Sign-in, sign-out, token renewal, session revocation, and authentication state synchronization should work together as parts of a coherent system rather than as isolated operations.

- **Integrated authentication capabilities.** Flexible login identifiers, rate limiting, device management, and session policies should be available as reusable capabilities rather than recurring implementation tasks, where supported by the selected architecture.

- **Security without loss of control.** Higher-level abstractions should reduce implementation effort while preserving explicit security guarantees, configurability, extensibility, and developer control.

These are design principles rather than a claim that every authentication architecture can provide identical behavior.

The question is how far they can be realized within a single authentication framework.

That is the question that led me to build UltimateAuth.

## Putting These Principles into Practice

UltimateAuth is my attempt to apply these principles to authentication in .NET, with particular attention to the Blazor developer experience.

Rather than introducing an entirely different programming model, the goal is to make authentication fit naturally into the one Blazor developers already use.

The following examples assume a configured UltimateAuth server, persistence provider, Blazor client, authentication endpoints, and a compatible application profile. The complete setup is described in the [UltimateAuth documentation](https://ultimateauth.com).

### Making Interactive Login Feel Natural

Let's return to the interactive login example from the beginning of this article.

Instead of calling `SignInManager` directly from a component event, we can express the authentication operation through a client API:

```razor
@rendermode InteractiveServer
@inject IUAuthClient UAuthClient

<button @onclick="LoginAsync">Sign in</button>

@if (!string.IsNullOrEmpty(errorMessage))
{
    <p role="alert">@errorMessage</p>
}

@code {
    private string? errorMessage;

    private async Task LoginAsync()
    {
        errorMessage = null;

        var result = await UAuthClient.Flows.TryLoginAsync(
            new LoginRequest
            {
                Identifier = username,
                Secret = password
            },
            UAuthSubmitMode.TryAndCommit);

        if (!result.IsSuccess)
        {
            errorMessage = "Unable to sign in.";
        }
    }
}
```

Notice how closely this resembles ordinary Blazor component development.

We inject a service, handle an interactive event, await a result, and update the UI accordingly.

The `TryAndCommit` mode separates the login attempt from the authentication commit.

If the initial attempt fails, the component receives structured feedback and can display an error without navigating away or reloading the page. Depending on the server's disclosure policy and the authentication response, the result can also contain information such as failure reasons, remaining attempts, lockout expiration, and rate-limiting metadata.

If the attempt succeeds, the framework proceeds with the authentication commit using the appropriate transport.

This distinction is important. A successful credential preview is not yet an established authenticated session.

The developer can choose between three submission behaviors:

| Submission mode | Behavior |
|---|---|
| `TryOnly` | Evaluate the login attempt without committing authentication. |
| `TryAndCommit` | Evaluate the attempt first, then initiate the authentication commit upon success. |
| `DirectCommit` | Submit directly to the commit operation without a separate preview. |

`DirectCommit` does not bypass credential validation. It simply avoids the separate preview step.

### What Happens After a Successful Login?

The authentication commit still needs to respect the browser and server communication boundaries.

Depending on the application profile and selected transport, UltimateAuth can perform the commit through a browser navigation submission or a fetch-based request.

A navigation-based submission allows the browser to perform the authentication request as a native document operation. This can establish the browser's authentication cookie and allow a new page and circuit to initialize under the authenticated identity.

A fetch-based submission can receive the commit response without requiring a full document navigation as part of the request itself. The client can then coordinate authentication state updates.

However, updating the authentication state observed by Blazor components does not automatically replace the principal associated with an existing server connection.

The transport can be selected explicitly where supported by the configured application profile:

```csharp
var result = await UAuthClient.Flows.TryLoginAsync(
    new LoginRequest
    {
        Identifier = username,
        Secret = password
    },
    UAuthSubmitMode.TryAndCommit,
    returnUrl: null,
    transport: UAuthLoginTransport.Fetch);
```

This example requests a fetch-based commit rather than relying on automatic transport selection.

The exact navigation behavior still depends on the effective return URL and application configuration. Fetch-based authentication does not, by itself, guarantee that every application can preserve its existing circuit and all component state after successful authentication.

The result semantics also depend on the transport. With a fetch-based commit, the client can observe the server's commit response. With a native navigation submission, initiating the submission successfully is not equivalent to receiving confirmation that server-side authentication has completed.

Production applications should also handle transport and protocol exceptions separately from ordinary authentication failures.

Most importantly, subsequent protected operations must be authorized against the actual authenticated identity through the appropriate server-side validation mechanism. A component's displayed authentication state must not be treated as a substitute for server-side authorization.

The benefit of the abstraction is not that these boundaries disappear. It is that the framework coordinates the authentication flow without requiring each component to implement its own authentication protocol.

### A Native Form-Based Approach

For browser-based password authentication, another approach is to keep credential inputs in the browser's native form rather than binding them to interactive .NET component state.

UltimateAuth provides a dedicated Blazor component for this purpose:

```razor
<UAuthLoginForm>
    <label for="login-identifier">Username or email</label>
    <input id="login-identifier" name="Identifier" autocomplete="username" />

    <label for="login-password">Password</label>
    <input id="login-password" name="Secret" type="password" autocomplete="current-password" />

    <button type="submit">Sign in</button>
</UAuthLoginForm>
```

The developer retains control over the form's appearance and structure, while the framework coordinates the authentication flow.

Unlike the preceding imperative example, this approach does not require the password to be stored in the interactive component's .NET state. The native input values are read in the browser and submitted through the authentication flow.

The credentials still need to reach the authentication endpoint securely. Avoiding component-state binding does not remove the need for secure transport or appropriate browser security protections.

The component also exposes an `OnTryResult` callback, allowing the surrounding UI to respond to the authentication attempt and display application-specific feedback.

The imperative and native form approaches address the same authentication problem at different levels of abstraction, with different credential-handling characteristics.

### Comparing the Integration Responsibilities

It is useful to compare the original login scenario across three approaches.

| Approach | Authentication request | Authentication state and UI coordination |
|---|---|---|
| Identity with static SSR | Conventional browser form submission | The subsequent request and page initialization establish the authenticated context. |
| Identity API endpoints | Browser HTTP request to the login endpoint | The application coordinates the response, navigation, and interactive authentication state as appropriate. |
| UltimateAuth | Framework-coordinated preview and commit, using a compatible browser transport | The framework provides flow and state integration, while the application selects the appropriate interaction and navigation behavior. |

All three approaches can be valid.

For an application that is comfortable with a dedicated login page, the standard Identity template may already provide an appropriate solution.

For an application that needs a custom interactive authentication experience, Identity API endpoints provide useful infrastructure on which to build.

UltimateAuth explores a different distribution of responsibilities: providing a reusable integration layer that coordinates these operations through a consistent application-facing API.

### Keeping Authentication Architecture Separate from Application Logic

Consider an application that initially uses server-managed sessions but later needs JWT-based authentication for distributed APIs.

Should that architectural decision require rewriting its login components?

UltimateAuth separates the application-facing authentication API from the underlying authentication mode.

| Mode | Authentication strategy | Revocation characteristics |
|---|---|---|
| PureOpaque | Opaque session identifiers with authoritative session validation. | Revoked sessions are rejected by subsequent authoritative validation. |
| Hybrid | Opaque session authentication with a separate access-token and refresh lifecycle. | Session-backed authentication can enforce revocation through authoritative validation. |
| SemiHybrid | JWT access tokens with server-managed session lineage. | Authoritative validation can enforce session revocation; locally validated JWTs may remain valid until expiration. |
| PureJwt | Session-independent JWT access-token validation, with persisted refresh credentials when issued. | Revoking refresh credentials does not immediately invalidate already-issued, locally validated access tokens. |

These modes describe authentication architecture rather than simply the mechanism used to deliver credentials.

Cookie versus header transport, opaque versus JWT credential formats, and local versus authoritative validation are related but distinct architectural decisions.

An application can explicitly select its authentication mode through configuration:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.AuthMode = UAuthMode.SemiHybrid;
});
```

With a compatible application profile, client transport, and resource validation configuration, the application-facing login call can remain the same.

This does not mean that changing authentication modes is always a configuration-only migration. Persistence requirements, credential delivery, resource validation, and deployment infrastructure may also need to change.

For example, SemiHybrid distinguishes between `Standard` validation, which can validate JWTs locally, and `HubValidated` validation, which performs authoritative checks against the authentication infrastructure.

These validation strategies offer different performance and revocation guarantees.

The goal is to preserve the application-facing programming model where possible, not to pretend that the underlying architectures are interchangeable.

### Expressing Requirements Instead of Implementing Mechanisms

The same principle applies to the authentication capabilities discussed earlier.

By default, UltimateAuth's reference identifier resolver supports usernames, email addresses, and phone numbers as identifiers for password-based login.

The application-facing login API does not require the application to distinguish between them:

```csharp
var request = new LoginRequest
{
    Identifier = identifier,
    Secret = password
};
```

There is no separate login method for each identifier type and no need for the component to resolve the corresponding user account.

But suppose an application wants to allow only usernames and email addresses for sign-in, excluding phone numbers.

That requirement can be expressed through configuration:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.LoginIdentifiers.AllowedTypes =
        new HashSet<UserIdentifierType>
        {
            UserIdentifierType.Username,
            UserIdentifierType.Email
        };
});
```

The login component remains unchanged. The reference identifier resolver enforces the application's configured identifier policy.

Identifier ownership verification is a separate policy decision. Supporting an email address or phone number as a login identifier does not imply that it has been verified or that passwordless authentication is enabled.

### Managing Devices and Sessions

For applications using session-backed authentication modes — PureOpaque, Hybrid, or SemiHybrid — device admission policies can be expressed through configuration.

For example, an application that wants to limit users to three active client devices can configure:

```csharp
builder.Services.AddUltimateAuthServer(options =>
{
    options.DeviceLimits.MaxDevices = 3;
});
```

By default, a login from a new device is rejected when the configured limit has been reached.

In this context, a device represents a distinct client-associated `DeviceId`, rather than a guaranteed identification of a physical hardware device.

The enforcement mechanism operates during session admission. It therefore does not apply to PureJwt in the same way, because PureJwt does not establish the server-managed sessions required by this mechanism.

Consistent enforcement under concurrent requests also depends on the persistence implementation. Custom persistence providers must preserve the required atomicity and concurrency guarantees, including when multiple application instances are involved.

For a user with an authenticated session chain, signing out from other devices can be expressed through another application-facing operation:

```csharp
var result = await UAuthClient.Flows.LogoutMyOtherDevicesAsync();

if (!result.IsSuccess)
{
    // Handle the failed revocation operation.
}
```

This operation preserves the caller's current session chain and revokes the user's other session chains.

The effective revocation guarantees depend on how subsequent requests are validated.

With authoritative session validation, revoked sessions can be rejected on subsequent validation. In SemiHybrid, however, an already-issued JWT accepted through local `Standard` validation may remain usable until its expiration.

This is an important distinction between providing a session revocation operation and guaranteeing immediate invalidation of every previously issued credential.

### Coordinating Authentication Renewal

The same architectural approach extends to token renewal.

UltimateAuth's client infrastructure provides refresh coordination and authentication recovery mechanisms. Within a refresh coordinator instance, concurrent operations can share an in-progress refresh rather than independently initiating competing refresh requests.

This addresses a common client-side concurrency problem without requiring each protected application request to implement its own renewal logic.

The guarantee is scoped to the coordinator instance. It is not a deployment-wide synchronization guarantee across independent browser tabs, clients, circuits, or application instances.

### A Different Distribution of Responsibilities

None of these examples eliminates the underlying complexity of authentication.

Credentials still need to be verified. Sessions still need to be managed consistently. Tokens still need to be validated and renewed securely. The boundaries between browser requests, server-side circuits, and client-side execution still need to be respected.

What changes is the distribution of responsibilities.

The application focuses on user interactions, business requirements, and security policies. The authentication framework provides reusable mechanisms that support them, subject to the guarantees of the selected architecture.

That is the kind of separation I believe authentication in Blazor should aim for.

*Further reading: [UltimateAuth documentation](https://ultimateauth.com) · [Source code](https://github.com/CodeBeamOrg/UltimateAuth)*

## Conclusion

Blazor has demonstrated how a unified programming model can simplify application development without eliminating the architectural complexity underneath it.

I believe authentication deserves the same ambition.

When evaluating an authentication integration, three practical questions are worth asking:

- Which operation actually establishes the authenticated identity?
- How does that identity become available to the interactive application?
- How is the identity validated when the next protected operation executes?

The answers reveal more about an authentication architecture than the simplicity of its login API alone.

A better developer experience should make these operations easier to coordinate without obscuring their security implications.

Ultimately, I believe developers should spend more time deciding what their applications need from authentication and less time figuring out how to make authentication work within their applications.

**Authentication is complex. Using it shouldn't be.**

## References

[1] Microsoft. [ASP.NET Core Blazor render modes](https://learn.microsoft.com/en-us/aspnet/core/blazor/components/render-modes?view=aspnetcore-11.0). Microsoft Learn.

[2] Microsoft. [ASP.NET Core Blazor authentication and authorization](https://learn.microsoft.com/en-us/aspnet/core/blazor/security/?view=aspnetcore-10.0). Microsoft Learn.

[3] MahdiElahi. (2025, April 13). [Auth pages with auto render mode in blazor — Discussion #61634](https://github.com/dotnet/aspnetcore/discussions/61634). ASP.NET Core GitHub Discussions. Includes a response from ASP.NET Core collaborator MackinnonBuck, April 23, 2025.

[4] Microsoft. [IHttpContextAccessor/HttpContext in ASP.NET Core Blazor apps](https://learn.microsoft.com/en-us/aspnet/core/blazor/components/httpcontext?view=aspnetcore-11.0). Microsoft Learn.

[5] Chiarelli, A. (2024, January 23). [Add Auth0 Authentication to Blazor Web Apps](https://auth0.com/blog/auth0-authentication-blazor-web-apps/). Auth0.

[6] OWASP Foundation. [Session Management Cheat Sheet — Simultaneous Session Logons](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#simultaneous-session-logons). OWASP Cheat Sheet Series.

[7] Microsoft. [Configure ASP.NET Core Identity — Lockout](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/identity-configuration?view=aspnetcore-11.0#lockout). Microsoft Learn.

[8] Microsoft. [How to use Identity to secure a Web API backend for SPAs](https://learn.microsoft.com/en-us/aspnet/core/security/authentication/identity-api-authorization?view=aspnetcore-11.0). Microsoft Learn.

[9] Brooks, F. P., Jr. (1987). [No Silver Bullet — Essence and Accidents of Software Engineering](https://doi.org/10.1109/MC.1987.1663532). *Computer*, 20(4), 10–19. IEEE. Originally published in 1986. [Available reprint](https://catalogimages.wiley.com/images/db/pdf/0818676094.excerpt.pdf#page=13).

[10] Clerk. [Session revocation — revokeSession()](https://clerk.com/docs/reference/backend/sessions/revoke-session). Clerk Documentation.

[11] Keycloak. [Server Administration Guide — User session limits](https://www.keycloak.org/docs/latest/server_admin/#_user-session-limits). Keycloak Documentation.

[12] Better Auth. [Rate Limit](https://better-auth.com/docs/concepts/rate-limit). Better Auth Documentation.

[13] Microsoft. [Rate limiting middleware in ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/performance/rate-limit?view=aspnetcore-11.0). Microsoft Learn.

[14] ASP.NET Core GitHub. (2024). [Interactive Server authentication and HTTP response boundaries — Issue #52326](https://github.com/dotnet/aspnetcore/issues/52326).

[15] ASP.NET Core GitHub. (2026). [Interactive rendering of Identity login pages in .NET 10 — Issue #65652](https://github.com/dotnet/aspnetcore/issues/65652).

[16] ASP.NET Core GitHub. (2023–2024). [Supporting static pages within globally interactive Blazor applications — Issue #51046](https://github.com/dotnet/aspnetcore/issues/51046).

[17] ASP.NET Core GitHub. (2024). [Server Interactive Blazor Pages do not respect Sign-out with multiple browser tabs — Issue #55925](https://github.com/dotnet/aspnetcore/issues/55925).

[18] ASP.NET Core GitHub. (2024). [Multiple Browser Tabs, Keeping Authentication State in Sync — Issue #56473](https://github.com/dotnet/aspnetcore/issues/56473).

[19] ASP.NET Core GitHub. (2025). [Clearing authentication cookies after server-side authentication state revalidation — Issue #62902](https://github.com/dotnet/aspnetcore/issues/62902).

[20] ASP.NET Core GitHub. (2026). [Consume SignalR authentication refresh in Blazor Server circuits — Issue #68170](https://github.com/dotnet/aspnetcore/issues/68170).