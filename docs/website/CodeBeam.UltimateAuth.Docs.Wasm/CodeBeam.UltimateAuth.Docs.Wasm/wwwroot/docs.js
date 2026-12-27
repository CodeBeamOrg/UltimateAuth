window.uaDocsScrollSpy = (() => {

    let lastId = null;
    let handler = null;
    let frame = null;
    let currentRef = null;
    let headingIds = [];
    let owner = null;

    function start(dotnetRef, ids, scope = "docs") {

        stop(owner);

        owner = scope;
        currentRef = dotnetRef;
        headingIds = ids ?? [];

        handler = scheduleUpdate;

        document.addEventListener("scroll", handler, {
            capture: true,
            passive: true
        });

        window.addEventListener("resize", handler);

        scheduleUpdate();
    }

    function scheduleUpdate() {

        if (frame !== null)
            return;

        frame = requestAnimationFrame(() => {
            frame = null;
            update();
        });
    }

    function update() {

        const elements = headingIds
            .map(id => document.getElementById(id))
            .filter(el => el !== null);

        if (!elements.length)
            return;

        const threshold = window.innerHeight * 0.35;

        let best = elements[0];
        let bestTop = -Infinity;

        for (const el of elements) {

            const top = el.getBoundingClientRect().top;

            if (top <= threshold && top >= bestTop) {
                best = el;
                bestTop = top;
            }
        }

        const scrollingElement = document.scrollingElement;

        if (scrollingElement &&
            scrollingElement.scrollHeight > window.innerHeight &&
            scrollingElement.scrollHeight -
            scrollingElement.scrollTop -
            window.innerHeight <= 4) {

            best = elements[elements.length - 1];
        }

        const id = best.id;

        if (!id || id === lastId)
            return;

        lastId = id;

        if (owner === "docs") history.replaceState(
            history.state,
            "",
            window.location.pathname +
            window.location.search +
            "#" + encodeURIComponent(id)
        );

        const reference = currentRef;

        reference?.invokeMethodAsync("SetActiveHeading", id)
            .catch(error => {
                if (reference === currentRef) {
                    console.debug("[Docs ScrollSpy]", error);
                }
            });
    }

    function stop(scope = "docs") {

        if (scope !== owner)
            return;

        if (handler) {

            document.removeEventListener(
                "scroll", handler, true);

            window.removeEventListener(
                "resize", handler);

            handler = null;
        }

        if (frame !== null) {
            cancelAnimationFrame(frame);
            frame = null;
        }

        currentRef = null;
        owner = null;
        headingIds = [];
        lastId = null;
    }

    function scrollTo(id) {

        const el = document.getElementById(id);

        if (!el)
            return;

        const offset = window.innerHeight * 0.30;

        const y =
            window.scrollY +
            el.getBoundingClientRect().top -
            offset;

        window.scrollTo({
            top: Math.max(0, y),
            behavior: "smooth"
        });
    }

    return {
        start,
        stop,
        scrollTo,
        reveal: id => document.getElementById(id)?.scrollIntoView()
    };

})();

window.highlightDocsCode = () => {

    if (!window.Prism)
        return;

    const containers = document.querySelectorAll(".docs-content");

    for (const container of containers) {
        Prism.highlightAllUnder(container);
    }
};

document.addEventListener("click", async (event) => {
    const button = event.target.closest(".docs-code-copy");

    if (!button) return;

    const wrapper = button.closest(".docs-code-wrapper");
    const code = wrapper?.querySelector("pre code");

    if (!code) return;

    const originalText = button.textContent;

    try {
        await navigator.clipboard.writeText(code.textContent);

        button.textContent = "Copied!";
        button.classList.add("copied");

        setTimeout(() => {
            button.textContent = originalText;
            button.classList.remove("copied");
        }, 2000);
    }
    catch (error) {
        console.error("Failed to copy code:", error);
    }
});
