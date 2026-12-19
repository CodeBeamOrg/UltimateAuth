import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { cp, mkdir, mkdtemp, readFile, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { createSearch, guideDocuments } from "../website/CodeBeam.UltimateAuth.Docs.Wasm/CodeBeam.UltimateAuth.Docs.Wasm.Client/wwwroot/js/docs-search-engine.mjs";

const root = fileURLToPath(new URL("../../", import.meta.url));
const utilities = join(root, "src", "utilities");
const project = name => join(utilities, "CodeBeam.UltimateAuth." + name);
const readJson = async path => JSON.parse(await readFile(path, "utf8"));
const hash = bytes => createHash("sha256").update(bytes).digest("hex");

function run(program, args, cwd, expectedError) {
    const result = spawnSync(program, args, { cwd, encoding: "utf8", timeout: 120_000 });
    if (result.error) throw result.error;
    const output = result.stdout + result.stderr;
    if (expectedError) {
        assert.notEqual(result.status, 0, output);
        assert.match(output, expectedError);
    } else {
        assert.equal(result.status, 0, output);
    }
    return result.stdout.trim();
}

async function write(path, data) {
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, typeof data === "string" ? data : JSON.stringify(data));
}

test("generates public search data, validates metadata and references, and exports and activates the bundle", async context => {
    const fixture = await mkdtemp(join(tmpdir(), "uauth-search-"));
    context.after(() => rm(fixture, { recursive: true, force: true }));
    const source = join(fixture, "docs", "content");
    const website = join(fixture, "website");
    const storage = join(website, "documentation");
    const docsFile = join(source, "security", "tokens.md");
    const vocabFile = join(source, "_search-vocabulary.json");
    const commit = run("git", ["rev-parse", "HEAD"], root);
    const baselineId = "9".repeat(32);
    const bundle = join(storage, "generations", "preview", baselineId);
    const apiTypeId = "a".repeat(64);
    const manifestPath = join(storage, "versions.json");
    const baselinePath = join(fixture, "baseline.json");
    const version = {
        id: "preview", generationId: baselineId, channel: "preview", releaseVersion: "0.2.0-preview.1",
        releaseCommitSha: commit, documentationCommitSha: commit, apiReferenceCommitSha: commit,
        publishedAt: "2025-01-01T00:00:00Z", hasApiReference: true, targetFrameworks: ["net10.0"]
    };

    const markdown = [
        "---", "title: Tokens", "group: security", "description: Token configuration",
        "keywords: session-cookie, access token", "---", "# Tokens", "", "Public introduction.",
        "", "## Configure a Token", "", "Use `__Host-Refresh` and `/auth/refresh` with `RefreshOptions`.",
        "", "### Details", "", "One more public section."
    ].join("\n");
    const catalog = { schemaVersion: 1, concepts: [
        { id: "jwt", term: "JSON Web Token", aliases: ["JWT"],
            references: [{ slug: "security/tokens", anchor: "configure-a-token" }], related: [] }
    ] };

    await write(docsFile, markdown);
    await write(vocabFile, catalog);
    for (const path of ["private", "authenticated", "admin", "sandbox", "tenant", "runtime"]) {
        await write(join(fixture, path, "secret.md"), "# ExcludedCanary\n");
    }
    await write(join(bundle, "api", "index.json"), {
        schemaVersion: 1, targetFrameworks: ["net10.0"], types: [{
            id: apiTypeId, uid: "Example.PublicType", name: "PublicType", fullName: "Example.PublicType",
            kind: "class", namespace: "Example", assemblyName: "Example", packageId: "Example",
            groupId: "example", groupTitle: "Example", groupOrder: 1, targetFrameworks: ["net10.0"]
        }]
    });
    await write(join(bundle, "api", "types", `${apiTypeId}.json`), {});
    await write(join(bundle, "docs", "docs-index.json"), [{ Slug: "old-guide" }]);
    await write(join(bundle, "docs", "old-guide.json"), {});
    await write(manifestPath, { schemaVersion: 1, versions: [version] });
    await cp(manifestPath, baselinePath);

    run("git", ["init", "--quiet"], source);
    run("git", ["add", "."], source);
    run("git", ["-c", "user.name=Test", "-c", "user.email=tests@example.invalid", "commit", "--quiet", "-m", "Fixture"], source);
    const guideCommit = run("git", ["rev-parse", "HEAD"], source);
    const builder = args => ["run", "--project", project("DocsBuilder"), "--", ...args];
    const build = builder([
        "--mode", "guides-only", "--sourceDir", source, "--outputDir", storage,
        "--releaseVersion", version.releaseVersion, "--releaseCommit", commit, "--documentationCommit", guideCommit
    ]);

    await write(docsFile, markdown.replace("session-cookie, access token", "session-cookie, SESSION-COOKIE"));
    run("dotnet", build, root, /Invalid search description or keywords/);
    await write(docsFile, markdown);

    await write(vocabFile, { schemaVersion: 2, concepts: [] });
    run("dotnet", build, root, /Expected vocabulary schema version 1/);
    await write(vocabFile, { ...catalog, concepts: [{ ...catalog.concepts[0], related: ["missing-concept"] }] });
    run("dotnet", build, root, /unknown related concept/);
    await write(vocabFile, { ...catalog, concepts: [{
        ...catalog.concepts[0], references: [{ slug: "security/tokens", anchor: "missing" }]
    }] });
    run("dotnet", build, root, /unresolved guide reference/);
    assert.deepEqual(await readJson(manifestPath), await readJson(baselinePath));
    await write(vocabFile, catalog);

    run("dotnet", [...build, "--strictRevisionValidation"], root);
    const active = (await readJson(manifestPath)).versions[0];
    assert.notEqual(active.generationId, baselineId);
    const generated = join(storage, "generations", "preview", active.generationId, "docs");
    const bytes = await readFile(join(generated, "search.json"));
    const { sections, concepts } = JSON.parse(bytes);
    assert.equal(sections.length, 3);
    assert.equal(sections[0].description, "Token configuration");
    assert.deepEqual(sections[0].keywords, ["session-cookie", "access token"]);
    assert.deepEqual(sections[2].breadcrumbs, ["security", "Tokens", "Configure a Token"]);
    assert.doesNotMatch(bytes.toString(), /ExcludedCanary|old-guide/);
    assert.equal((await readJson(join(generated, "docs-index.json")))[0].Slug, "security/tokens");
    const page = await readJson(join(generated, "security", "tokens.json"));
    assert.match(page.Html, /id="configure-a-token"/);
    assert.equal(createSearch(guideDocuments(sections, "/docs/preview"), concepts)("JWT")[0].url,
        "/docs/preview/security/tokens#configure-a-token");

    const exportDir = join(fixture, "publication");
    run("dotnet", builder(["--export-publication", "--outputDir", storage, "--publicationDir", exportDir,
        "--documentationId", "preview", "--baselineManifest", baselinePath]), root);
    assert.deepEqual(await readFile(join(exportDir, "bundle", "docs", "search.json")), bytes);
    assert.equal((await readJson(join(exportDir, "checksums.json")))["docs/search.json"], hash(bytes));

    const publishTarget = join(fixture, "server");
    await cp(storage, join(publishTarget, "documentation"), { recursive: true, filter: path => !path.includes(active.generationId) });
    await cp(baselinePath, join(publishTarget, "documentation", "versions.json"));
    const descriptor = await readJson(join(exportDir, "publication.json"));
    await mkdir(join(publishTarget, "staging"), { recursive: true });
    await rename(exportDir, join(publishTarget, "staging", descriptor.publicationId));
    run("dotnet", ["run", "--project", project("DocsPublisher"), "--", "--root", publishTarget,
        "--publication-id", descriptor.publicationId], root);
    assert.deepEqual(await readFile(join(publishTarget, "documentation", "generations", "preview",
        active.generationId, "docs", "search.json")), bytes);
});
