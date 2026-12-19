# UltimateAuth Documentation

This directory contains the documentation content, API reference configuration, and website application for UltimateAuth.

## Directory Structure

| Directory | Purpose |
|---|---|
| `content/` | Markdown documentation and guides |
| `api-reference/` | API reference generation configuration |
| `website/` | Blazor documentation website |

## Local Development

Open the UltimateAuth solution, select the documentation website as the startup project, and run it in Debug configuration.

Guides are generated automatically during development builds. No manual documentation generation is required.

Changes to Markdown files are reflected after rebuilding the website.

## API Reference Development

API reference generation is optional during local development.

To generate the API reference, run the following commands from the repository root:

```shell
dotnet tool restore
dotnet run --project src/utilities/CodeBeam.UltimateAuth.DocsBuilder -- --dev --include-api
```

The generated API reference is preserved across subsequent development builds.

Run the same command again whenever the API reference needs to be refreshed.

## Generated Artifacts

Development documentation is stored in `artifacts/documentation-dev`.

Release documentation is stored separately in `artifacts/documentation`.

Generated documentation artifacts must not be committed to the repository.

## Contributing

- Edit Markdown files when contributing to guides.
- Edit XML documentation comments when improving API documentation.
- Edit the website application when contributing to the documentation experience.
- Keep generated artifacts separate from source changes.

Documentation website changes and documentation content generation are independent operations.