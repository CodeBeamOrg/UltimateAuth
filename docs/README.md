# UltimateAuth Documentation

This directory contains the documentation content, API reference configuration, and website application for UltimateAuth.

## Directory Structure

| Directory | Purpose |
|---|---|
| `content/` | Markdown documentation and guides |
| `articles/` | Unversioned technical articles and author metadata |
| `api-reference/` | API reference generation configuration |
| `website/` | Blazor documentation website |

## Local Development

Open the UltimateAuth solution, select the documentation website as the startup project, and run it in Debug configuration.

Guides are generated automatically during development builds. No manual documentation generation is required.

Changes to Markdown files are reflected after rebuilding the website.

## Articles

The website builds article content from `articles/<slug>/index.md`. Each
article keeps its slug and directory name when the title or content changes.
Place cover images and other assets in the same directory or under `assets/`.
The builder copies only referenced files. Relative links point to these assets,
root-relative links point to website pages, and fragment links point to the
current article. Use headings starting at level two and standard Markdown for
tables, footnotes, links, and images. Raw HTML renders as text.

Register the author in `articles/authors.json` using a stable kebab-case key.
An entry requires a `name` and can include an HTTPS `avatar`, a `biography`, and
an array of HTTPS `links`.

```yaml
---
title: "Article title"
slug: article-slug
description: "A short description."
author: author-id
publishedAt: null
updatedAt: null
category: Engineering
tags: [Authentication, Architecture]
coverImage: cover.webp
coverImageAlt: "Describe what the cover shows."
featured: false
draft: true
---
```

Omit the cover fields for an article without a cover. Use ISO dates
(`YYYY-MM-DD`) once the publication or update date is known. Set `draft: false`
and supply the approved publication date to publish through the next website
deployment. Article URLs, RSS, search, and the sitemap are independent of
documentation versions and package releases.

Run this command from the repository root to review the draft at `/articles`.

```shell
dotnet run --project docs/website/CodeBeam.UltimateAuth.Docs.Wasm/CodeBeam.UltimateAuth.Docs.Wasm -p:PreviewArticles=true
```

Draft preview is generated only for an explicit Debug build and served only in
Development. The RSS feed and sitemap continue to list published articles
during preview. Website publish output carries only production article
artifacts. Keep generated files out of version control.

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
## Documentation search

Unified Search uses the selected guide or API version. From other website pages it
uses the default documentation version. The search engine and data load when the
dialog opens. Older bundles without search data still have guide title and group
search through their existing navigation index.

The Markdown builder emits `docs/search.json` inside each guide bundle. It contains
the page title, section headings and anchors from the rendered HTML, breadcrumbs,
optional metadata, and searchable text. Public API type names and summaries come
from that same generation’s API index. The website includes short search entries
for the home and Samples pages.

Guide frontmatter accepts a single-line `description` and a comma-separated
`keywords` value. Both are optional. Empty descriptions, blank keywords, and
case-insensitive duplicate keywords fail the build.

The vocabulary catalog lives in `content/_search-vocabulary.json` alongside the
guides it references. Each concept has a stable `id`, a canonical `term`, an
`aliases` array, a `references` array of guide slugs with optional anchors, and a
`related` array of concept IDs. A related link is directional. Add both directions
when the discovery should work both ways. The builder validates terms, references,
and relationships against the selected guide revision. Generation, publication,
and rollback use the existing documentation bundle lifecycle.

MiniSearch 7.2.0 is vendored as a browser module with its MIT license and npm
tarball integrity information in the website client’s `wwwroot/lib/minisearch`.
Run the search and publication tests with Node.js 24 and the .NET 11 SDK.

```shell
node --test docs/tests/*.test.mjs
```
