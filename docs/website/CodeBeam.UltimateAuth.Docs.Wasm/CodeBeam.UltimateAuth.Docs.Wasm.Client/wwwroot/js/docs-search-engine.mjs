import MiniSearch from "../lib/minisearch/minisearch-7.2.0.mjs";

const technicalToken = /(?:\/[\p{L}\p{N}_{}%@.+-]+)+\/?|[\p{L}\p{N}_][\p{L}\p{N}_]*(?:[.:-][\p{L}\p{N}_]+)*/gu;
const tokens = text => text.match(technicalToken) ?? [];
const normalized = text => text.trim().toLowerCase().replace(/\s+/gu, " ");
const guideKey = (slug, anchor) => JSON.stringify([slug, anchor ?? null]);

function resultUrl(root, path, anchor) {
    return `${root}/${path.map(encodeURIComponent).join("/")}${anchor ? "#" + encodeURIComponent(anchor) : ""}`;
}

function formatCategory(category) {
    if (!category) return "";

    return category
        .split("-")
        .filter(Boolean)
        .map(word =>
            word.charAt(0).toUpperCase() + word.slice(1)
        )
        .join(" ");
}

export function apiMemberDocuments(members, root) {
    return members.map(member => ({
        title: member.name,
        kind: member.kind,

        identifiers: [
            member.shortName,
            member.name,
            member.uid,
            `${member.typeName}.${member.shortName}`,
            `${member.typeFullName}.${member.shortName}`
        ],

        breadcrumbs: [
            "API Reference",
            member.namespace,
            member.typeName
        ],

        description: member.summary ?? "",

        url: resultUrl(
            root,
            [member.assemblyName, member.typeUid],
            member.anchor
        )
    }));
}

export function guideDocuments(sections, root) {
    return sections.map(section => ({
        ...section,
        key: guideKey(section.slug, section.anchor),
        breadcrumbs: ["Documentation", ...(section.breadcrumbs ?? []).map(
            (part, index) =>
                index === 0 ? formatCategory(part) : part
        )],
        url: resultUrl(
            root,
            section.slug.split("/"),
            section.anchor
        )
    }));
}

export function apiDocuments(types, root) {
    return types.map(type => ({
        title: type.name,
        identifiers: [type.name, type.fullName, type.uid],
        breadcrumbs: ["API Reference", type.packageId, type.namespace],
        description: type.summary ?? "",
        url: resultUrl(root, [type.assemblyName, type.uid])
    }));
}

export function createSearch(documents, concepts = []) {
    const fields = ["title", "heading", "description", "keywords", "breadcrumbs", "text", "identifiers"];
    const index = new MiniSearch({
        fields,
        extractField: (document, field) => {
            const value = document[field];
            return Array.isArray(value) ? value.join(" ") : value;
        },
        tokenize: (text, field) => {
            const words = tokens(text);
            if (!field) return words;
            // Retain qualified names and paths while also indexing their component words.
            return words.flatMap(word => [...new Set([word, ...word.split(/[/.:-]+/u).filter(Boolean)])]);
        }
    });

    const entries = documents.map((document, id) => ({ ...document, id }));
    const guideEntries = new Map(entries.filter(entry => entry.key).map(entry => [entry.key, entry]));
    const conceptsById = new Map(concepts.map(concept => [concept.id, concept]));
    const conceptsByTerm = new Map(concepts.flatMap(concept =>
        [concept.term, ...concept.aliases].map(term => [normalized(term), concept])));
    const exact = new Map();

    for (const entry of entries) {
        const values = fields.flatMap(field => entry[field] ?? []);
        const identifiers = values.flatMap(tokens).filter(word =>
            /[/.:_-]|[a-z\d][A-Z]|^[A-Z]{2,}$/u.test(word));
        for (const identifier of new Set([...identifiers, ...(entry.identifiers ?? [])].map(normalized))) {
            if (!exact.has(identifier)) exact.set(identifier, new Set());
            exact.get(identifier).add(entry.id);
        }
    }
    index.addAll(entries);

    return query => {
        const term = normalized(query);
        if (!term || !tokens(term).length) return [];

        const ranked = index.search(term, {
            combineWith: "AND",
            prefix: (_term, position, terms) => position === terms.length - 1 && _term.length >= 2,
            fuzzy: word => /^[a-z]{4,}$/u.test(word) ? 0.2 : false,
            boost: { identifiers: 7, heading: 5, title: 4, keywords: 3, description: 2, breadcrumbs: 1, text: 1 }
        });
        const ranks = new Map(ranked.map(hit => [hit.id, hit]));
        const exactIds = exact.get(term) ?? new Set();
        const compare = (a, b) => (ranks.get(b)?.score ?? 0) - (ranks.get(a)?.score ?? 0) || a - b;
        const results = new Map();

        function add(entry, relation, concept) {
            if (!entry || results.has(entry.url) || results.size === 12) return;
            const matches = [...new Set([...tokens(query), ...Object.keys(ranks.get(entry.id)?.match ?? {})])];
            results.set(entry.url, { ...entry, relation, concept, matches });
        }

        const concept = conceptsByTerm.get(term);
        const directEntries = concept?.references.map(ref => guideEntries.get(guideKey(ref.slug, ref.anchor))) ?? [];
        for (const entry of directEntries) add(entry, "concept", concept.term);
        for (const id of [...exactIds].sort(compare).slice(0, concept ? 5 : 12)) add(entries[id]);
        for (const relatedId of concept?.related ?? []) {
            const related = conceptsById.get(relatedId);
            for (const ref of related.references)
                add(guideEntries.get(guideKey(ref.slug, ref.anchor)), "related", related.term);
        }
        for (const id of [...ranks.keys()].sort(compare)) add(entries[id]);
        return [...results.values()];
    };
}

async function readJson(path, allowMissing = false) {
    const response = await fetch(path);
    if (allowMissing && response.status === 404) return null;
    if (!response.ok) throw new Error(`Search data request failed (${response.status}).`);
    return response.json();
}

const websiteDocuments = [
    { title: "UltimateAuth", url: "/", description: "Open-source authentication framework for .NET with sessions, cookies, tokens, and Blazor and MAUI clients." },
    { title: "Samples", url: "/samples", description: "Working examples for Blazor Server, Blazor WebAssembly, UAuthHub, EF Core, in-memory storage, and Resource APIs." }
];

export async function loadSearch({
    contentRoot,
    guidesRoot,
    apiRoot,
    articlesIndex
}) {
    const [guideData, apiData, apiSearchData, articleData] =
        await Promise.all([
            contentRoot ? readJson(
                `${contentRoot}/docs/search.json`,
                true
            ) : null,
            apiRoot
                ? readJson(`${contentRoot}/api/index.json`)
                : null,
            apiRoot
                ? readJson(
                    `${contentRoot}/api/search.json`,
                    true
                )
                : null,
            articlesIndex ? readJson(articlesIndex, true) : null
        ]);

    if (
        (guideData && guideData.schemaVersion !== 1) ||
        (apiData && apiData.schemaVersion !== 1) ||
        (apiSearchData && apiSearchData.schemaVersion !== 1) ||
        (articleData && articleData.schemaVersion !== 1)
    ) {
        throw new Error(
            "Unsupported documentation search data."
        );
    }

    const sections = guideData?.sections ??
        (contentRoot ? (await readJson(
            `${contentRoot}/docs/docs-index.json`
        )).map(guide => ({
            slug: guide.slug ?? guide.Slug,
            title: guide.title ?? guide.Title,
            breadcrumbs: [guide.group ?? guide.Group]
        })) : []);

    const types = apiData?.types ?? [];
    const members = apiSearchData?.members ?? [];

    const summaries = types.some(type => type.summary)
        ? document.createElement("template")
        : null;

    const apiTypes = types.map(type => {
        if (!type.summary)
            return type;

        summaries.innerHTML = type.summary;

        return {
            ...type,
            summary: summaries.content.textContent
                .replace(/\s+/gu, " ")
                .trim()
        };
    });

    return createSearch([
        ...guideDocuments(sections, guidesRoot),
        ...apiDocuments(apiTypes, apiRoot),
        ...apiMemberDocuments(members, apiRoot),
        ...(articleData?.sections ?? []).map(section => ({
            ...section,
            url: resultUrl("/articles", [section.slug], section.anchor)
        })),
        ...websiteDocuments
    ], guideData?.concepts);
}

export function matchPattern(matches) {
    const terms = [...matches].filter(Boolean).sort((a, b) => b.length - a.length);
    return terms.length ? new RegExp(terms.map(term => term.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&")).join("|"), "giu") : null;
}

export function excerpt(result, limit = 164) {
    const pattern = matchPattern(result.matches);
    const text = [result.text, result.description].find(value => pattern && value?.search(pattern) >= 0)
        ?? (result.description || result.text || "");
    const hit = pattern ? text.search(pattern) : -1;
    const start = Math.max(0, hit - 42);
    let end = Math.min(text.length, start + limit);
    if (end < text.length && text.lastIndexOf(" ", end) > start) end = text.lastIndexOf(" ", end);
    return `${start ? "…" : ""}${text.slice(start, end).trim()}${end < text.length ? "…" : ""}`;
}
