let mermaidPromise;
let diagramSequence = 0;

async function getMermaid() {
    if (!mermaidPromise) {
        mermaidPromise = import(
            "../lib/mermaid/mermaid.esm.min.mjs"
        ).then(module => module.default);

        mermaidPromise.catch(() => {
            mermaidPromise = undefined;
        });
    }

    return mermaidPromise;
}

export async function renderDiagrams(container) {
    if (!container) {
        return;
    }

    const diagrams = Array.from(
        container.querySelectorAll(
            "pre.mermaid:not([data-rendered])"
        )
    );

    if (diagrams.length === 0) {
        return;
    }

    const mermaid = await getMermaid();

    mermaid.initialize({
        startOnLoad: false,
        securityLevel: "strict",
        theme: "default",
        suppressErrorRendering: true
    });

    for (const diagram of diagrams) {
        if (diagram.dataset.rendered) {
            continue;
        }

        diagram.dataset.rendered = "pending";

        try {
            const source = diagram.textContent.trim();

            const id = `docs-mermaid-${++diagramSequence}`;

            const { svg } = await mermaid.render(id, source);

            if (!diagram.isConnected) {
                continue;
            }

            diagram.innerHTML = svg;
            diagram.dataset.rendered = "true";
        } catch (error) {
            delete diagram.dataset.rendered;

            console.error(
                "Unable to render Mermaid diagram.",
                error
            );
        }
    }
}
