---
title: Configure EF Core persistence and migrations
order: 5
group: how-to-guides
---

# Configure EF Core persistence and migrations

After establishing login locally, switch the server or Hub to the [EF Core bundle and provider registration](/docs/getting-started/real-world-setup#persistent-storage-with-entity-framework-core). Match the EF design package, provider, and tooling to the chosen EF Core version. Start from the [EF Core Blazor or Hub sample](/samples) when you need a project template.

From the solution directory, select the migrations project and the startup project that configures the same provider and `UAuthDbContext`. In a single project both selections can point to the application project.

```text
dotnet ef migrations add InitUAuth --context UAuthDbContext --project <migrations-project> --startup-project <host-project>
dotnet ef database update --context UAuthDbContext --project <migrations-project> --startup-project <host-project>
```

Use `InitUAuth` for a new database. For existing data, keep the current migration history and generate the upgrade from that model. Review the migration with your database provider, apply it first to a disposable copy, and confirm existing account access, new user provisioning, authorization and persistence after a restart. Never point a sample that resets its data at the deployment database.

Continue with [production deployment](/docs/how-to-guides/deploy-to-production) or the [0.2.0 upgrade sequence](/docs/migration/v0.2.0#upgrade-runbook).
