export function mount(trigger, dialog, interop) {
    const events = new AbortController();
    const listen = (target, name, handler) => target.addEventListener(name, handler, { signal: events.signal });
    const input = dialog.querySelector("input");
    const results = dialog.querySelector("[role=listbox]");
    const status = dialog.querySelector("[data-status]");
    const retry = dialog.querySelector("[data-retry]");
    let focusBeforeOpen;
    let request = 0;
    let cache;
    let engine;
    let search;
    let selected = -1;

    function select(position, scroll = false) {
        results.children[selected]?.setAttribute("aria-selected", "false");
        selected = position;
        const option = results.children[selected];
        if (!option) {
            input.removeAttribute("aria-activedescendant");
            return;
        }

        option.setAttribute("aria-selected", "true");
        input.setAttribute("aria-activedescendant", option.id);
        if (scroll) option.scrollIntoView({ block: "nearest" });
    }

    function clearResults() {
        select(-1);
        results.replaceChildren();
        results.hidden = true;
        input.setAttribute("aria-expanded", "false");
    }

    function appendText(element, text, matches) {
        const pattern = engine.matchPattern(matches);
        let offset = 0;
        if (pattern) {
            for (const match of text.matchAll(pattern)) {
                const highlight = document.createElement("mark");
                highlight.textContent = match[0];
                element.append(text.slice(offset, match.index), highlight);
                offset = match.index + match[0].length;
            }
        }
        element.append(text.slice(offset));
    }

    function render() {
        clearResults();
        if (!search) return;
        if (!input.value.trim()) {
            status.textContent = "Enter a documentation topic or identifier.";
            return;
        }

        const hits = search(input.value);
        status.textContent = hits.length === 0 ? "No results found." :
            `${hits.length} ${hits.length === 1 ? "result" : "results"} shown.`;

        hits.forEach((hit, position) => {
            const link = document.createElement("a");
            link.href = hit.url;
            link.id = `docs-search-result-${position}`;
            link.className = "docs-search-result";
            link.tabIndex = -1;
            link.setAttribute("role", "option");
            link.setAttribute("aria-selected", "false");

            const title = document.createElement("strong");
            title.className = "docs-search-result-title";
            appendText(title, hit.heading || hit.title, hit.matches);
            link.append(title);

            const path = [...(hit.breadcrumbs ?? [])];

            if (!hit.heading && path.at(-1) === hit.title) {
                path.pop();
            }

            const breadcrumbs = path
                .filter(Boolean)
                .filter((part, index, parts) =>
                    index === 0 || part !== parts[index - 1]
                );

            if (breadcrumbs.length) {
                const breadcrumb = document.createElement("span");
                breadcrumb.className = "docs-search-result-breadcrumb";

                breadcrumb.textContent = breadcrumbs.join(" › ");

                link.append(breadcrumb);
            }

            const snippet = engine.excerpt(hit);

            if (snippet) {
                const description = document.createElement("span");
                description.className = "docs-search-result-description";

                appendText(description, snippet, hit.matches);

                link.append(description);
            }

            if (hit.relation === "related") {
                const relation = document.createElement("span");
                relation.className = "docs-search-result-relation";
                relation.textContent = `Related concept · ${hit.concept}`;

                link.append(relation);
            }

            results.append(link);
        });

        if (hits.length) {
            results.hidden = false;
            input.setAttribute("aria-expanded", "true");
            select(0);
        }
    }

    async function load() {
        const id = ++request;
        search = null;
        clearResults();
        retry.hidden = true;
        status.textContent = "Loading search…";
        try {
            const [module, scope] = await Promise.all([
                import("./docs-search-engine.mjs"),
                interop.invokeMethodAsync("ResolveSearchScopeAsync")
            ]);
            const key = JSON.stringify(scope);
            if (id !== request) return;
            const loaded = cache?.key === key ? cache.search : await module.loadSearch(scope);
            if (id !== request) return;

            cache = { key, search: loaded };
            engine = module;
            search = loaded;
            render();
        } catch (error) {
            if (id !== request) return;
            console.warn("Documentation search could not load.", error);
            status.textContent = "Search could not load.";
            retry.hidden = false;
        }
    }

    function open() {
        if (dialog.open) {
            input.focus();
            return;
        }
        focusBeforeOpen = document.activeElement;
        input.value = "";
        dialog.showModal();
        input.focus();
        void load();
    }

    listen(trigger, "click", open);
    listen(document, "keydown", event => {
        if (event.defaultPrevented || event.altKey || event.shiftKey || !(event.ctrlKey || event.metaKey) ||
            event.key.toLowerCase() !== "k") return;
        event.preventDefault();
        open();
    });
    listen(dialog.querySelector("[data-close]"), "click", () => dialog.close());
    listen(dialog, "keydown", event => {
        if (event.key === "Escape" && !event.isComposing) {
            event.preventDefault();
            dialog.close();
        }
    });
    listen(dialog, "close", () => {
        ++request;
        search = null;
        focusBeforeOpen?.focus({ preventScroll: true });
    });
    listen(retry, "click", () => {
        input.focus();
        void load();
    });
    listen(input, "input", render);
    listen(input, "keydown", event => {
        const count = results.children.length;
        if (!count || event.isComposing) return;
        if (event.key === "ArrowDown" || event.key === "ArrowUp") {
            event.preventDefault();
            const step = event.key === "ArrowDown" ? 1 : -1;
            select((selected + step + count) % count, true);
        } else if (event.key === "Enter") {
            event.preventDefault();
            results.children[selected]?.click();
        }
    });
    listen(results, "click", event => {
        const link = event.target.closest("a");

        if (!link || event.ctrlKey || event.metaKey ||
            event.shiftKey || event.altKey) return;

        dialog.close();
    });

    return {
        dispose() {
            ++request;
            events.abort();
            if (dialog.open) dialog.close();
        }
    };
}
