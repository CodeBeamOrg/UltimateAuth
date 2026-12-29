# Identity Lab security suite

Tests run on the repository's latest test target, currently .NET 11. Relational tests require Docker with permission to start containers or the dedicated PostgreSQL connection described below. Run from the repository root:

```sh
dotnet test --project tests/CodeBeam.UltimateAuth.IdentityLab.Tests/CodeBeam.UltimateAuth.IdentityLab.Tests.csproj -c Release --report-trx
```

The repository selects Microsoft.Testing.Platform in `global.json`. Use `--report-trx` for TRX output and `--filter-trait "Category=Render"` for trait filtering. CI collects coverage with `coverlet.MTP`; the Identity Lab job preserves the assembly include and migration-file exclusion through `--coverlet-include` and `--coverlet-exclude-by-file`.

By default, each database test class starts PostgreSQL 17 through Testcontainers. Every test gets a new database, applies the actual LabDbContext migrations, and drops its database on disposal. Security and integration tests never use EF InMemory. Nothing connects to application production databases.

Alternatively set `IDENTITYLAB_TEST_POSTGRES` to a connection string for a **dedicated test PostgreSQL instance**. Its login needs CREATE DATABASE and permission to drop the databases it creates. Only databases named `identitylab_test_<generated GUID>` are created/dropped. This setting bypasses Docker; it does not bypass relational tests. Missing infrastructure fails fixture initialization rather than silently skipping tests.

Tests replace authenticated-context sources and selected framework store/client contracts with Moq. The actual Lab services, policies, relational model, migrations and transaction boundaries execute normally. The focused mock tests do not exercise framework persistence. Integration/RegistrationIntegrationTests additionally composes the real framework services, both PostgreSQL DbContexts, migrations, seed contributors, registration, member provisioning, demo assignment and rollback deletion. Contexts.cs uses a small reflection adapter because AccessContext construction is internal; production visibility and authorization remain unchanged.

`Regression/SystemRoleIdentityTests.cs` verifies the rejection of an invalid system role assignment. The historical `KnownDefect=SystemRoleIdentity` trait still identifies the regression case. Normal local and CI runs include it.

See [coverage matrix](docs/security-coverage.md) and [execution report](docs/execution-report.md). The project is included in the solution. CI runs it in a dedicated PostgreSQL job on the latest test target and uploads TRX results even on failure.

## Page render suite

The `Rendering` tests use bUnit and run on the latest test target without Docker or PostgreSQL:

```sh
dotnet test --project tests/CodeBeam.UltimateAuth.IdentityLab.Tests/CodeBeam.UltimateAuth.IdentityLab.Tests.csproj -c Release --filter-trait "Category=Render"
```

The real pages and child components render with MudBlazor services and a popover provider. External client calls use explicit Moq responses. Dashboard initialization uses real Lab services with a uniquely named EF InMemory LabDbContext store; this verifies component initialization and navigation branches, not relational behavior. Existing service regression tests and their PostgreSQL fixtures are unchanged. Direct page rendering does not exercise router authorization or layouts.

All 24 routable application page components have smoke test mappings (28 page-render cases and one route inventory guard). New pages need a real render test annotated with `[SmokeTestFor(typeof(PageComponent))]`; the route guard reports missing types and their route aliases. Existing behavioral render cases are preserved. No additional dependencies were introduced by the completion phase.

See [page inventory and validation limits](docs/page-render-coverage.md).
