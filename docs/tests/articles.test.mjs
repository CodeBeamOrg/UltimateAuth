import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { loadSearch } from "../website/CodeBeam.UltimateAuth.Docs.Wasm/CodeBeam.UltimateAuth.Docs.Wasm.Client/wwwroot/js/docs-search-engine.mjs";

const root = fileURLToPath(new URL("../../", import.meta.url));
const builder = join(root, "src", "utilities", "CodeBeam.UltimateAuth.DocsBuilder");
const article = "why-authentication-in-blazor-is-still-more-complicated-than-it-should-be";
const readJson = async path => JSON.parse(await readFile(path, "utf8"));

async function write(path, data) {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, data);
}

function dotnet(args, expectedError) {
    const result = spawnSync("dotnet", args, { cwd: root, encoding: "utf8", timeout: 120_000 });
    if (result.error) throw result.error;
    const output = result.stdout + result.stderr;
    if (expectedError) {
        assert.notEqual(result.status, 0, output);
        assert.match(output, expectedError);
    } else {
        assert.equal(result.status, 0, output);
    }
}

const fixtureArticle = (slug, draft) => [
    "---", 'title: "A technical article <example>"', "description: A searchable example",
    "slug: " + slug, "author: author", "publishedAt: 2025-01-02", "updatedAt: 2025-01-03",
    "category: Engineering", "tags: [Blazor, Architecture]", "draft: " + draft,
    "coverImage: assets/diagram.svg", "coverImageAlt: An architecture diagram", "---", "",
    "## Circuit Identity", "", "A reproducible entry for unified indexing.[^note]", "",
    "## Circuit Identity", "", "![Diagram](assets/diagram.svg)", "",
    "<script>raw_html_canary()</script>", "",
    "[^note]: A reference."
].join("\n");

async function startSite(site) {
    const documentation = join(site, "fixture-documentation");
    await mkdir(documentation, { recursive: true });
    const child = spawn("dotnet", [join(site, "CodeBeam.UltimateAuth.Docs.Wasm.dll")], {
        cwd: site,
        env: { ...process.env, ASPNETCORE_ENVIRONMENT: "Production", ASPNETCORE_URLS: "http://127.0.0.1:0",
            Documentation__StoragePath: documentation }
    });
    let log = "";
    const url = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
            child.kill();
            reject(new Error("Website startup timed out.\n" + log));
        }, 30_000);
        const collect = chunk => {
            log += chunk;
            const match = log.match(/Now listening on: (http:\/\/127\.0\.0\.1:\d+)/);
            if (match) {
                clearTimeout(timer);
                resolve(match[1]);
            }
        };
        child.stdout.on("data", collect);
        child.stderr.on("data", collect);
        child.on("error", error => { clearTimeout(timer); reject(error); });
        child.on("exit", code => { clearTimeout(timer); reject(new Error("Website exited " + code + "\n" + log)); });
    });
    return {
        get: path => fetch(url + path),
        stop: async () => {
            const exit = once(child, "exit");
            child.kill();
            await exit;
        }
    };
}

test("validates articles, builds repeatable public and preview artifacts, and removes stale output", async context => {
    const directory = await mkdtemp(join(tmpdir(), "ua-articles-"));
    context.after(() => rm(directory, { recursive: true, force: true }));
    const source = join(directory, "source");
    const output = join(directory, "output");
    const publicFile = join(source, "public-entry", "index.md");
    const draftFile = join(source, "draft-entry", "index.md");
    const publicText = fixtureArticle("public-entry", false);
    const diagram = '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"></svg>';

    await write(join(source, "authors.json"), '{"author":{"name":"Example Author"}}');
    await write(publicFile, publicText);
    await write(draftFile, fixtureArticle("draft-entry", true));
    for (const slug of ["public-entry", "draft-entry"])
        await write(join(source, slug, "assets", "diagram.svg"), diagram);

    const publishedSite = process.env.ARTICLE_SITE_OUTPUT;
    if (!publishedSite) {
        dotnet(["build", builder, "-c", "Release", "-m:1"]);
    }
    const builderDll = join(builder, "bin", "Release", "net11.0", "CodeBeam.UltimateAuth.DocsBuilder.dll");
    const build = (error, preview = false) => dotnet([builderDll, "--articles", source, output, ...(preview ? ["--preview"] : [])], error);

    const duplicate = join(source, "z-copy", "index.md");
    await write(duplicate, publicText);
    build(/duplicate slug/);
    await rm(dirname(duplicate), { recursive: true });

    for (const [from, to, error] of [
        ["title: ", "unknownField: ", /unknownField/],
        ["draft: false", "draft: false\ndraft: true", /Duplicate/iu],
        ["slug: public-entry", "slug: bad_slug", /Invalid or duplicate slug/],
        ["author: author", "author: absent", /Unknown author/],
        ["2025-01-02", "2025-02-31", /YYYY-MM-DD/],
        ["2025-01-02", "null", /requires a publication date/],
        ["2025-01-03", "2025-01-01", /cannot precede/],
        ["coverImageAlt: An architecture diagram", "coverImageAlt: ''", /coverImageAlt/],
        ["assets/diagram.svg", "../diagram.svg", /Invalid article asset path/],
        ["assets/diagram.svg", "assets/missing.svg", /Missing article asset/],
        ["## Circuit Identity", "# Another title", /front matter/],
        ["A reproducible entry", "[link](javascript:example) A reproducible entry", /Unsafe article URL/]
    ]) {
        await write(publicFile, publicText.replace(from, to));
        build(error);
    }

    await write(publicFile, publicText);
    build(undefined, true);
    const publicRoot = join(output, "article-content");
    const previewRoot = join(output, "article-preview");
    const publicPage = join(publicRoot, "pages", "public-entry.json");
    const page = await readJson(publicPage);
    assert.deepEqual(page.headings.map(x => x.id), ["circuit-identity", "circuit-identity-1"]);
    assert.equal(page.summary.author.name, "Example Author");
    assert.equal(page.summary.readingMinutes, 1);
    assert.doesNotMatch(page.html, /<script>/i);
    assert.match(page.html, /\/articles\/public-entry#fn/);
    assert.match(page.html, /alt="Diagram"/);
    assert.equal(await readFile(join(publicRoot, "assets", "public-entry", "assets", "diagram.svg"), "utf8"), diagram);

    const index = await readJson(join(publicRoot, "index.json"));
    assert.deepEqual(index.map(x => x.slug), ["public-entry"]);
    assert.equal((await readJson(join(previewRoot, "index.json"))).length, 2);
    for (const path of ["pages/draft-entry.json", "assets/draft-entry/assets/diagram.svg"])
        await assert.rejects(readFile(join(publicRoot, path)), { code: "ENOENT" });
    const feed = await readFile(join(publicRoot, "feed.xml"), "utf8");
    assert.match(feed, /https:\/\/ultimateauth\.com\/articles\/public-entry/);
    assert.doesNotMatch(feed, /draft-entry/);
    assert.doesNotMatch(await readFile(join(previewRoot, "feed.xml"), "utf8"), /draft-entry/);

    const search = await readJson(join(publicRoot, "search.json"));
    assert.ok(search.sections.every(section => section.slug === "public-entry"));
    context.mock.method(globalThis, "fetch", async path => new Response(JSON.stringify(
        path === "/article-content/search.json" ? search : { schemaVersion: 1, sections: [] })));
    for (const version of [null, "preview", "0.2"]) {
        const find = await loadSearch({
            contentRoot: version ? "/documentation/" + version : null,
            guidesRoot: "/docs/" + version,
            articlesIndex: "/article-content/search.json"
        });
        const result = find("Circuit Identity")[0];
        assert.match(result.url, /^\/articles\/public-entry#circuit-identity/);
        assert.deepEqual(result.breadcrumbs.slice(0, 3), ["Articles", "Engineering", "Example Author"]);
    }
    context.mock.restoreAll();

    build();
    assert.deepEqual(await readJson(publicPage), page);
    await assert.rejects(readFile(join(previewRoot, "index.json")), { code: "ENOENT" });

    if (publishedSite) {
        const site = join(directory, "site");
        await cp(publishedSite, site, { recursive: true });
        const real = await startSite(site);

        try {
            const response = await real.get("/articles/" + article);

            assert.equal(response.status, 200);

            const html = await response.text();

            assert.match(html, /<h1[^>]*>Why Authentication in Blazor/);
            assert.match(html, /The Promise of Blazor/);
            assert.match(html, /Understanding the Architectural Friction/);
            assert.match(html, /Authentication is complex\. Using it shouldn't be\./);

            assert.match(
                html,
                /rel="canonical" href="https:\/\/ultimateauth\.com\/articles\//
            );

            assert.doesNotMatch(
                html,
                /name="robots" content="noindex/
            );

            assert.equal(
                (await real.get(
                    "/article-content/pages/" + article + ".json"
                )).status,
                200
            );

            for (const path of [
                "/articles",
                "/article-content/index.json",
                "/article-content/search.json",
                "/articles/feed.xml",
                "/sitemap.xml"
            ]) {
                const response = await real.get(path);

                assert.equal(response.status, 200);
                assert.match(await response.text(), new RegExp(article));
            }
        } finally {
            await real.stop();
        }

        const siteArticleRoot = join(site, "article-content");

        await rm(siteArticleRoot, {
            recursive: true,
            force: true
        });

        await cp(publicRoot, siteArticleRoot, {
            recursive: true
        });
        const fixture = await startSite(site);
        try {
            const response = await fixture.get("/articles/public-entry");
            assert.equal(response.status, 200);
            const html = await response.text();
            assert.match(html, /<h1>A technical article &lt;example&gt;<\/h1>/);
            assert.equal([...html.matchAll(/<h1[ >]/g)].length, 1);
            assert.equal([...html.matchAll(/<meta name="description"/g)].length, 1);
            assert.match(html, /<title>A technical article &lt;example&gt; \| UltimateAuth<\/title>/);
            assert.match(html, /rel="canonical" href="https:\/\/ultimateauth\.com\/articles\/public-entry"/);
            assert.match(html, /property="og:image" content="https:\/\/ultimateauth\.com\/article-content\/assets\/public-entry\/assets\/diagram.svg"/);
            assert.match(html, /name="twitter:card" content="summary_large_image"/);
            const structured = JSON.parse(html.match(/<script type="application\/ld\+json">(.*?)<\/script>/s)[1]);
            assert.equal(structured["@type"], "TechArticle");
            assert.equal(structured.author.name, "Example Author");
            assert.equal(structured.datePublished, "2025-01-02");
            assert.match(await (await fixture.get("/sitemap.xml")).text(), /public-entry<\/loc>\s*<lastmod>2025-01-03/);
            assert.match(await (await fixture.get("/articles/feed.xml")).text(), /public-entry/);
            const asset = await fixture.get("/article-content/assets/public-entry/assets/diagram.svg");
            assert.equal(asset.status, 200);
            assert.match(asset.headers.get("content-security-policy"), /sandbox/);
            assert.equal(await asset.text(), diagram);
            assert.equal((await fixture.get("/articles/unknown")).status, 404);
            assert.equal(
                (await fixture.get("/articles/draft-entry")).status,
                404
            );

            assert.equal(
                (await fixture.get(
                    "/article-content/pages/draft-entry.json"
                )).status,
                404
            );

            for (const path of [
                "/articles",
                "/article-content/index.json",
                "/article-content/search.json",
                "/articles/feed.xml",
                "/sitemap.xml"
            ]) {
                const response = await fixture.get(path);

                assert.equal(response.status, 200);
                assert.doesNotMatch(await response.text(), /draft-entry/);
            }
        } finally {
            await fixture.stop();
        }
    }

    await write(publicFile, fixtureArticle("public-entry", true));
    build();
    assert.deepEqual(await readJson(join(publicRoot, "index.json")), []);
    await assert.rejects(readFile(publicPage), { code: "ENOENT" });
    await assert.rejects(readFile(join(publicRoot, "assets", "public-entry", "assets", "diagram.svg")), { code: "ENOENT" });
});
