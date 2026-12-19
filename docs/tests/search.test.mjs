import assert from "node:assert/strict";
import { test } from "node:test";
import { apiDocuments, apiMemberDocuments, createSearch, excerpt, guideDocuments, loadSearch, matchPattern }
    from "../website/CodeBeam.UltimateAuth.Docs.Wasm/CodeBeam.UltimateAuth.Docs.Wasm.Client/wwwroot/js/docs-search-engine.mjs";

const guides = guideDocuments([
    { slug: "tokens", anchor: "json-web-token", title: "Token Guide", heading: "JSON Web Token",
        text: "See TokenValidationOptions and /auth/refresh with __Host-Refresh." },
    { slug: "tokens", anchor: "revocation", title: "Token Guide", heading: "Revocation",
        text: "Invalidate refresh credentials according to the current session state." },
    { slug: "options", title: "Configuration", keywords: ["session-cookie"], text: "Use TokenValidationOptionsBuilder." }
], "/docs/0.2");

const api = apiDocuments([{
    name: "TokenValidationOptions", fullName: "Example.TokenValidationOptions",
    uid: "Example.TokenValidationOptions", assemblyName: "Example.AspNetCore",
    packageId: "Example.AspNetCore", namespace: "Example", summary: "Validation settings."
}], "/api/0.2");

const search = createSearch([...guides, ...api], [
    { id: "jwt", term: "JSON Web Token", aliases: ["JWT"],
        references: [{ slug: "tokens", anchor: "json-web-token" }], related: ["revocation"] },
    { id: "revocation", term: "Token Revocation", aliases: [],
        references: [{ slug: "tokens", anchor: "revocation" }], related: [] }
]);

test("prioritizes whole technical identifiers and matches endpoints and cookie names case-insensitively", () => {
    assert.equal(search("tokenvalidationoptions")[0].url, "/api/0.2/Example.AspNetCore/Example.TokenValidationOptions");
    assert.equal(search("EXAMPLE.TOKENVALIDATIONOPTIONS")[0].url, api[0].url);
    assert.equal(search("/AUTH/REFRESH")[0].url, guides[0].url);
    assert.equal(search("__host-refresh")[0].url, guides[0].url);
    assert.equal(search("session-cookie")[0].url, guides[2].url);
});

test("ranks prefix and typo results deterministically", () => {
    assert.equal(search("TokenValidationOpt")[0].url, api[0].url);
    assert.equal(search("credentails")[0].url, guides[1].url);
    assert.deepEqual(search("token"), search("TOKEN").map(result => ({
        ...result, matches: [...new Set(result.matches.map(match => match.toLowerCase()))]
    })));
    assert.deepEqual(search("zzznomatch"), []);
});

test("maps abbreviations and canonical terms to sections and labels directed related concepts", () => {
    for (const term of ["JWT", "json web token"]) {
        const hits = search(term);
        assert.equal(hits[0].url, "/docs/0.2/tokens#json-web-token");
        assert.equal(hits[0].relation, "concept");
        const related = hits.find(result => result.relation === "related");
        assert.equal(related.url, "/docs/0.2/tokens#revocation");
        assert.equal(related.concept, "Token Revocation");
    }
});

test("extracts and safely matches excerpts for punctuated identifiers", () => {
    const result = search("/AUTH/REFRESH")[0];
    assert.match(excerpt(result), /\/auth\/refresh/);
    assert.equal("x Example.Options+".match(matchPattern(["Example.Options+"]))[0], "Example.Options+");
});

test("loads the exact generation and uses the existing navigation index for older bundles", async context => {
    const contentRoot = "/documentation/generations/0.2/testfixture";
    const assets = new Map([
        [`${contentRoot}/docs/docs-index.json`, [{ Slug: "quickstart", Title: "Quickstart", Group: "Getting Started" }]],
        [`${contentRoot}/api/index.json`, { schemaVersion: 1, types: [] }]
    ]);
    const fetch = context.mock.method(globalThis, "fetch", async path =>
        assets.has(path) ? Response.json(assets.get(path)) : new Response(null, { status: 404 }));

    const oldSearch = await loadSearch({ contentRoot, guidesRoot: "/docs/0.2", apiRoot: "/api/0.2" });
    assert.equal(oldSearch("quickstart")[0].url, "/docs/0.2/quickstart");
    assert.equal(oldSearch("samples")[0].url, "/samples");
    assert.deepEqual(
        fetch.mock.calls
            .map(call => call.arguments[0])
            .sort(),
        [
            ...assets.keys(),
            `${contentRoot}/docs/search.json`,
            `${contentRoot}/api/search.json`
        ].sort()
    );

    assets.set(`${contentRoot}/docs/search.json`, { schemaVersion: 9 });
    await assert.rejects(loadSearch({ contentRoot, guidesRoot: "/docs/0.2", apiRoot: null }), /Unsupported/);
});

test("finds API methods and properties with member anchors", () => {
    const members = apiMemberDocuments([
        {
            name: "LoginAsync(LoginRequest)",
            shortName: "LoginAsync",
            uid: "Example.IUAuthClient.LoginAsync(Example.LoginRequest)",
            kind: "Method",
            typeName: "IUAuthClient",
            typeFullName: "Example.IUAuthClient",
            typeUid: "Example.IUAuthClient",
            assemblyName: "Example.Client",
            namespace: "Example",
            packageId: "Example.Client",
            anchor: "member-login-async",
            summary: "Authenticates a user."
        },
        {
            name: "IsAuthenticated",
            shortName: "IsAuthenticated",
            uid: "Example.IUAuthClient.IsAuthenticated",
            kind: "Property",
            typeName: "IUAuthClient",
            typeFullName: "Example.IUAuthClient",
            typeUid: "Example.IUAuthClient",
            assemblyName: "Example.Client",
            namespace: "Example",
            packageId: "Example.Client",
            anchor: "member-is-authenticated",
            summary: "Indicates whether the user is authenticated."
        }
    ], "/api/0.2");

    const memberSearch = createSearch(members);

    const typeUrl =
        "/api/0.2/Example.Client/Example.IUAuthClient";

    assert.equal(
        memberSearch("LoginAsync")[0].url,
        `${typeUrl}#member-login-async`
    );

    assert.equal(
        memberSearch("IUAuthClient.LoginAsync")[0].url,
        `${typeUrl}#member-login-async`
    );

    assert.equal(
        memberSearch("loginasync")[0].url,
        `${typeUrl}#member-login-async`
    );

    assert.equal(
        memberSearch("IsAuthenticated")[0].url,
        `${typeUrl}#member-is-authenticated`
    );
});
