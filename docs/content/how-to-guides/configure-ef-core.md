---
title: Configure EF Core persistence and migrations
order: 5
group: how-to-guides
---

# Configure EF Core persistence and migrations

Use this workflow to create or update the authentication database owned by an UltimateAuth server or Hub. Start with a working host and a disposable database. Keep the generated migrations in source control alongside the application that owns the schema.

## Configure the provider and tooling

Install `CodeBeam.UltimateAuth.EntityFrameworkCore.Bundle` in the host and choose an EF Core provider. The repository demonstrates `Microsoft.EntityFrameworkCore.Sqlite`. Match your EF Core provider and tools to the runtime major resolved for your target framework. The 0.2.0 EF integration targets EF Core 8, 9, 10 and 11 on the corresponding .NET targets. Check the resolved versions with `dotnet list package --include-transitive` and keep the provider, runtime and tooling on compatible patch versions.

- For the .NET CLI, install a matching `dotnet-ef` using `dotnet tool install --global dotnet-ef --version <ef-version>` or restore the repository's tool manifest when it supplies the correct version. Reference `Microsoft.EntityFrameworkCore.Design` in the startup project.
- For Visual Studio Package Manager Console, install `Microsoft.EntityFrameworkCore.Tools` in the applicable project. This supplies the PMC cmdlets. Use `Microsoft.EntityFrameworkCore.Design` in the startup project if design-time services are missing. PMC does not require the `dotnet-ef` tool.

In the ASP.NET Core host's `Program.cs`, replace the existing persistence registration on the Server builder. Keep the existing Server options delegate if it sets secrets, modes or other host configuration.

```csharp
using CodeBeam.UltimateAuth.EntityFrameworkCore;
using CodeBeam.UltimateAuth.Server.Extensions;
using Microsoft.EntityFrameworkCore;

// After creating builder. Keep any existing AddUltimateAuthServer options here.
var connectionString = builder.Configuration.GetConnectionString("UltimateAuth")
    ?? throw new InvalidOperationException("Missing UltimateAuth connection string.");

builder.Services.AddUltimateAuthServer()
    .AddUltimateAuthEntityFrameworkCore(db => db.UseSqlite(connectionString));
```

For local SQLite, set `ConnectionStrings:UltimateAuth` to `Data Source=uauth.db`. For a separate migrations assembly, configure the provider's migrations assembly and reference it from the startup project. The tooling must construct the same `UAuthDbContext` and select the same provider as the deployed host. If the host cannot build at design time, provide a design-time context factory that uses the same provider configuration and keeps deployment secrets outside source control.

## .NET CLI

In this example, `src/AuthHost` is both the migrations and startup project. Replace those paths with the project that owns the migrations and the executable host. Use the first command only for a new migration history.

```shell
dotnet ef migrations add InitUAuth --context UAuthDbContext --project src/AuthHost --startup-project src/AuthHost
dotnet ef migrations list --context UAuthDbContext --project src/AuthHost --startup-project src/AuthHost
dotnet ef migrations script 0 InitUAuth --output uauth-init.sql --context UAuthDbContext --project src/AuthHost --startup-project src/AuthHost
dotnet ef database update InitUAuth --context UAuthDbContext --project src/AuthHost --startup-project src/AuthHost
```

For a database already at `InitUAuth`, generate the next migration against the existing model snapshot. Review the SQL from the last migration applied to the target database.

```shell
dotnet ef migrations add UpgradeUAuth --context UAuthDbContext --project src/AuthHost --startup-project src/AuthHost
dotnet ef migrations script InitUAuth UpgradeUAuth --output uauth-upgrade.sql --context UAuthDbContext --project src/AuthHost --startup-project src/AuthHost
dotnet ef database update UpgradeUAuth --context UAuthDbContext --project src/AuthHost --startup-project src/AuthHost
```

## Visual Studio Package Manager Console

Use the project names as they appear in Solution Explorer. With separate projects, specify the migrations project in `-Project` and the executable host in `-StartupProject`.

```powershell
Add-Migration InitUAuth -Context UAuthDbContext -Project AuthHost -StartupProject AuthHost
Get-Migration -Context UAuthDbContext -Project AuthHost -StartupProject AuthHost
Script-Migration -From 0 -To InitUAuth -Output uauth-init.sql -Context UAuthDbContext -Project AuthHost -StartupProject AuthHost
Update-Database -Migration InitUAuth -Context UAuthDbContext -Project AuthHost -StartupProject AuthHost
```

For an existing database, use the next migration name and the last applied migration.

```powershell
Add-Migration UpgradeUAuth -Context UAuthDbContext -Project AuthHost -StartupProject AuthHost
Script-Migration -From InitUAuth -To UpgradeUAuth -Output uauth-upgrade.sql -Context UAuthDbContext -Project AuthHost -StartupProject AuthHost
Update-Database -Migration UpgradeUAuth -Context UAuthDbContext -Project AuthHost -StartupProject AuthHost
```

## Review, apply, and verify

For development, apply directly to a disposable database and test restart persistence. For production, back up the database, review the provider-specific SQL, rehearse on a populated copy, and apply once through the deployment process before resuming application writes. Avoid combining `EnsureCreated` with migrations. Review index filters, column alterations, data backfills, and unique constraints on the actual provider. SQLite can require table rebuilds and cannot generate idempotent migration scripts for arbitrary histories.

| Symptom | Check |
|---|---|
| Tool cannot create the context | Confirm startup project, Design package, provider registration and design-time connection configuration. |
| Multiple contexts found | Pass `UAuthDbContext` explicitly and confirm you are targeting UltimateAuth's migrations. |
| Migrations assembly differs | Point to the project containing the snapshot and configure the same assembly in the provider. |
| Tables already exist or pending model changes appear | Inspect migration history, provider, model snapshot and actual schema before generating or applying new migrations. |
| Index creation fails | Check for pre-existing duplicate records and review the intended data transformation before retrying. |

Verify the migration list, log in as an existing user, exercise authorization, and restart the host to confirm persistence. For schema and credential compatibility specific to 0.2.0, use the [release upgrade guide](/docs/migration/v0.2.0#database-migration).

[EF Core .NET CLI reference](https://learn.microsoft.com/en-us/ef/core/cli/dotnet) · [EF Core PMC reference](https://learn.microsoft.com/en-us/ef/core/cli/powershell) · [SQLite limitations](https://learn.microsoft.com/en-us/ef/core/providers/sqlite/limitations)
