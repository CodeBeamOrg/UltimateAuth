# Contributing to UltimateAuth

Thank you for your interest in UltimateAuth! 💜

UltimateAuth is a community-first, open-source authentication and authorization framework for modern .NET applications. Contributions of every size are welcome: questions, bug reports, ideas, documentation, examples, tests, code, and thoughtful feedback.

**You do not need to be an expert to contribute.** Our goal is to make collaboration approachable, constructive, and enjoyable.

## Join the community

- [GitHub Issues](https://github.com/CodeBeamOrg/UltimateAuth/issues) — report bugs and suggest improvements.
- [GitHub Discussions](https://github.com/CodeBeamOrg/UltimateAuth/discussions) — ask questions and explore ideas, when discussions are enabled.
- [Discord](https://discord.gg/QscA86dXSR) — meet contributors, ask for help, and share feedback.

If you are unsure where to start, open an issue or say hello on Discord.

## Reporting bugs and suggesting features

A good title and a short, clear description are usually enough to get started. Templates are helpful, but not mandatory.

For bug reports, please share whatever you can:

- What you expected to happen and what actually happened.
- The UltimateAuth version, .NET version, and relevant client/runtime, if known.
- A small reproduction, code snippet, logs, or steps to reproduce, if available.

For feature ideas, describe the problem you want to solve and how you imagine the feature helping users.

**Please do not post passwords, tokens, private keys, personal data, or sensitive logs.** If you believe you found a security vulnerability, use the private process in [SECURITY.md](SECURITY.md) rather than opening a public issue.

## Pull requests

We welcome pull requests, including small fixes and improvements.

1. Fork the repository and create a branch for your work.
2. Make a focused change, with tests when practical.
3. Open a pull request targeting the **`dev`** branch.
4. Use a descriptive title and explain what changed and why.

There is no strict pull request format. If a change fixes an issue, feel free to link it. Draft pull requests and work-in-progress discussions are welcome.

For substantial architectural changes or new authentication behavior, opening an issue first is encouraged so we can align on the approach and avoid wasted effort. This is a recommendation, not a barrier to proposing ideas.

Maintainers may suggest revisions, request tests, or help refine the approach. Reviews are intended to improve the contribution, not discourage contributors.

### Pull Request Titles

We prefer concise pull request titles following this convention:

`type(scope): Short Description in Title Case`

Common types include `feat`, `fix`, `refactor`, `test`, `docs`, `perf`, and `chore`.

Examples:

- `fix(security): Enforce Preview Receipt Consumption`
- `feat(client): Add Unified Session Validation`
- `test(server): Cover Concurrent Artifact Consumption`
- `docs(auth): Clarify Authentication Modes`

Use lowercase types and scopes, with a Title Case description.

This is a preferred convention, not a strict requirement. Clear, descriptive titles are always welcome, especially from first-time contributors.

## Building and testing

The repository contains the `UltimateAuth.slnx` solution and unit/integration test projects.

From the repository root, you can try:

```bash
dotnet restore UltimateAuth.slnx
dotnet build UltimateAuth.slnx
dotnet test UltimateAuth.slnx
```

Some integration tests or samples may require additional configuration or infrastructure. If a command fails or you cannot run a test, simply mention it in your pull request. You do not need a perfect local environment to start contributing.

## Test project responsibilities

- Unit owns isolated runtimes and service scopes. Integration covers real HTTP, authentication, and native rate limiting. EF Core Integration covers relational persistence and PostgreSQL locks. Identity Lab covers its application and persistence. Shared Test Infrastructure is a support library.
- Own and dispose test-created clients, scopes, hosts, and databases. Use the verified password seed only for scenarios requiring an active password and verified username. Tests of other states set their preconditions explicitly.
- Advance a test-owned application clock for domain deadlines. Use wall-relative timestamps for native JWT validation and monotonic elapsed time for real timers. Use named gates with bounded, cancellable waits and drain started tasks before teardown.
- Keep raw negative HTTP requests explicit. Configure authentication mode and transport for the scenario. Only delete the exact PostgreSQL database owned by the test.
- Unit and Integration use two xUnit collection workers. Keep mutable fixture state within its owning collection. CI runs coverage projects sequentially because Coverlet modifies instrumented binaries in place.

Run the full solution with `dotnet test UltimateAuth.slnx`. For an individual project, use `dotnet test --project <path-to-csproj>`. The repository uses Microsoft Testing Platform. Pass `--list-tests` to discover cases, `--filter-class '*RateLimitingTests'` for the native limiter contracts, or `--coverlet --coverlet-output-format cobertura --report-trx` for coverage and TRX output.

EF Core Integration starts PostgreSQL through Docker by default. Set `UAUTH_TEST_POSTGRES` to use an existing PostgreSQL server that permits creating and dropping databases. Identity Lab has a separate `IDENTITYLAB_TEST_POSTGRES` setting and exercises its application migrations.

## Generating test data

Use the `CodeBeam.UltimateAuth.Tests.Infrastructure.Data` namespace and give each test its own `TestData` instance.

```csharp
var data = new TestData();
var tenant = data.Tenants.Create("team");
var alice = data.Users.Named("alice", tenant);
var phone = data.Devices.Named("phone");
var lineage = data.Lineages.Create(alice, phone);
var replacement = data.Sessions.CreateForChain(lineage.Chain);
```

`Ids.DefaultTenant` is the production single-tenant sentinel. The default user and device are stable within the instance. Named IDs are case-sensitive, type-separated and stable for the same namespace. Supply an explicit `identityNamespace` GUID to reproduce named IDs across instances. Use `NewUser`, `NewTenant`, `NewDevice`, `NewSession`, `NewChain` and `NewRoot` for fresh IDs. Reusing an explicit namespace can reproduce resource names, so tests that persist them still need independent stores or namespaces.

`TestData` owns a manual clock by default. Pass your runtime or host clock to match its application time. Lineage construction captures one timestamp and attaches its initial session through the domain operation. `CreateRoot` and `CreateChain` let you construct additional chains. `CreateForChain` inherits the tenant, user and device. Use the domain factories or raw requests directly for intentionally invalid relationships. The production root constructor assigns a fresh ID, even if named IDs elsewhere are reproducible.

Data generation is independent of DI, persistence and authentication. Use the existing runtimes to obtain caller-owned scopes and explicit seeding for persisted accounts. Generated IDs can be created concurrently. Give mutable objects and caller-supplied clocks an appropriate owner before sharing them.

## Contributing to documentation

Documentation is an important part of UltimateAuth. Corrections, examples, explanations and improvements are always welcome.

Documentation content is maintained under `docs/content`.

The documentation system includes versioned content, generated API references, and unified search.

When contributing to documentation:

- Prefer editing source content rather than generated artifacts.
- Keep examples aligned with the current public API.
- Use established UltimateAuth terminology consistently.
- Add search vocabulary entries when they improve concept discovery.
- Avoid treating related authentication concepts as interchangeable synonyms.

For documentation build and validation instructions, see the [Documentation Guide](docs/README.md).

## Architecture and security

UltimateAuth separates authentication, authorization, sessions, credentials, domain responsibilities, and client/runtime adaptation.

Before making a substantial architectural or security-sensitive change, please read:

- [Canonical architecture](.ultimateauth/architecture.md)
- [AI-assisted development guardrails](.ultimateauth/ai-guardrails.md), particularly if you use coding agents

These documents guide architectural decisions; they are not intended to prevent questions, alternative proposals, or constructive discussion. If you believe an architectural rule should change, raise the proposal for maintainer review rather than silently bypassing it.

Security-sensitive changes may need more thorough review and regression tests than routine changes.

## Using AI-assisted tools

AI tools are welcome as development aids. Contributors remain responsible for understanding their changes, reviewing generated code, and accurately describing what was tested.

Please do not submit unreviewed generated changes or claim that tests were run when they were not.

## Licensing

UltimateAuth is licensed under the [Apache License 2.0](LICENSE.txt). By contributing, you agree that your submitted contributions may be incorporated into the project under its applicable contribution and licensing terms.

If a separate contributor agreement is introduced, its requirements will be documented before enforcement.

## Contributor License Agreement (CLA)

UltimateAuth welcomes contributions from the open-source community.

Contributors retain copyright ownership of their original contributions unless otherwise agreed in writing.

By submitting a contribution, contributors agree that their contributions are provided under the project's Apache License, Version 2.0, and confirm that they have the necessary rights to submit them.

UltimateAuth intends to adopt the .NET Foundation Contributor License Agreement (CLA) process if accepted as a .NET Foundation project.

Once the CLA process is implemented, contributors may be required to sign the applicable agreement before their pull requests can be merged.

## A welcoming community

Be respectful, assume good intentions, and help others learn. Different experience levels and perspectives make the project better.

**Thank you for helping build UltimateAuth.**

## Framework targeting and CI

`UltimateAuthTargetFrameworks` in `Directory.Build.props` is the supported library
framework list. Keep it unique and in ascending version order. The last entry
becomes `UltimateAuthLatestTargetFramework`, which the four executable test projects inherit
from `tests/Directory.Build.props`. Behavioral tests run once on that latest framework; older frameworks receive package build
verification for those targets. The native rate limiter contracts run in Integration through their own minimal ASP.NET Core TestHost. The former standalone runner executed the same linked contracts.

The 33 library projects under `src/` and the packable `Sample.Seed` project use
`UltimateAuthBuildTargetFrameworks`, which defaults to the supported list. CI can
select a supported build subset through that property without changing the
frameworks of single-target applications. `Sample.Shared.Hub` is a separate,
packable net10-only Razor library. Applications, other samples, docs, and the two
build tools retain their explicit net10 targets. Docker builds also restrict library
builds to their net10 application target, so adding a newer library framework
does not require upgrading those container SDKs.

The CI policy job queries evaluated MSBuild properties for every project. It
checks solution membership, all expected library targets, and latest-only test
targets, then generates the compatibility matrix and an exact package/framework
table in the job summary. Each matrix job pins `global.json` **in its own checkout**
to the SDK installed for its framework, so a newer preinstalled SDK cannot hide
an older-SDK build failure. The committed `global.json` still selects MTP without
pinning an SDK.

The test job retains the full solution build, but builds libraries only for the
latest framework and the frameworks needed by intentional single-target projects.
Identity Lab keeps its separate PostgreSQL job, TRX output, and assembly-scoped
coverage. The publishing workflow also derives its SDK list from the central
property.

For example, changing the central list to `net10.0;net11.0` automatically generates
two SDK build jobs and moves all regular tests to net11. No workflow matrix edits
are needed. Framework-specific package references (notably Blazor, EF Core, and
TestHost) still need compatible versions when adding a new framework. Retarget
net10-only application/tool exceptions before eventually removing net10 itself;
CI rejects that omission rather than silently excluding projects.

### Windows Build Notes

When building the full solution on Windows, Blazor WebAssembly projects may generate long intermediate paths during Webcil conversion.

If a build fails with a path-related error:

- Enable Windows long path support (`LongPathsEnabled = 1`).
- Alternatively, clone the repository to a short path such as `C:\src\UltimateAuth`.
- Clean the affected project's `bin` and `obj` directories before rebuilding.

This is a build-environment consideration and does not require changing any UltimateAuth source code.

## Adding Security Events

Identify whether the public fact is an accepted transition, completed workflow or command, rejection, or anomaly. Locate the authoritative operation and derive the resolved tenant and affected subject from its accepted evidence. Keep contexts immutable and small. Exclude credentials, proofs, personal identifiers and raw request or store state.

Publish at the application boundary after required work returns, outside framework-owned retry callbacks and authentication fences. Reuse the scoped dispatcher and its observer check before creating occurrence metadata. Specify repeats, no-ops, provider limitations, and enclosing transactions. Add contract and producer tests and use deterministic gates for concurrency. Update the [Security Events catalog](docs/content/security/security-events.md) and the context's XML comments. Future authentication factors, step-up and device policies use these same conventions.
