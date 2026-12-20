---
title: Integrate with ASP.NET Core
order: 8
group: how-to-guides
---

# Integrate with ASP.NET Core

An MVC or Razor Pages host can run UltimateAuth Server in the same ASP.NET Core process and protect application endpoints with ASP.NET Core authorization. The `Client.AspNetCore` package provides client services. It does not scaffold MVC/Razor Pages sign-in UI. This route establishes the server and authorization boundary. For a maintained complete browser sign-in example use the [Interactive Server tutorial](/docs/getting-started/quickstart).

Install `CodeBeam.UltimateAuth.InMemory.Bundle` for local development and optionally `CodeBeam.UltimateAuth.Sample.Seed` for disposable accounts. Use the matching package release across all dependencies. Generate and configure both required default-provider keys using the [QuickStart instructions](/docs/getting-started/quickstart). The Web Server profile defaults to Hybrid. Preserve the configured transport when adding a browser login.

```csharp
using CodeBeam.UltimateAuth.InMemory;
using CodeBeam.UltimateAuth.Sample.Seed.Extensions;
using CodeBeam.UltimateAuth.Server.Extensions;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddRazorPages();
builder.Services.AddUltimateAuthServer(options =>
{
    options.Cryptography.TokenHashingKey =
        builder.Configuration["UltimateAuth:Cryptography:TokenHashingKey"]
        ?? throw new InvalidOperationException("Missing token hashing key.");
    options.Cryptography.JwtSigningKey =
        builder.Configuration["UltimateAuth:Cryptography:JwtSigningKey"]
        ?? throw new InvalidOperationException("Missing signing key.");
}).AddUltimateAuthInMemory();

if (builder.Environment.IsDevelopment())
{
    builder.Services.AddUltimateAuthSampleSeed();
}

var app = builder.Build();
app.UseHttpsRedirection();
app.UseUltimateAuthWithAspNetCore();
app.UseAntiforgery();
app.MapUltimateAuthEndpoints();
app.MapRazorPages();
app.MapGet("/account/check", () => Results.Ok("Signed in")).RequireAuthorization();

if (app.Environment.IsDevelopment())
{
    await app.SeedUltimateAuthAsync();
}

app.Run();
```

Call `/account/check` before signing in and confirm it denies anonymous access. Wire your application UI to the [login](/docs/auth-flows/login-flow) and [logout](/docs/auth-flows/logout-flow) contracts using the browser transport and antiforgery appropriate for that configuration. After sign-in, verify a successful response and verify denial after sign-out. If the credential is missing from the protected request, inspect the configured transport, HTTPS and cookie scope before changing authorization policy. There is no maintained MVC/Razor Pages sample or verified full sign-in template for this route in the release source.
