// The start page: read the pasted text, let the analyst choose a link, start the scan.
"use strict";
(() => {
    const form = $("scan-form"), input = form.elements.url, button = $("scan-button");
    const error = $("scan-error"), choice = $("link-choice");

    function busy(on) {
        button.disabled = on;
        button.textContent = on ? "Starting\u2026" : "Scan";
    }

    function element(tag, className, text) {
        const el = document.createElement(tag);
        if (className) el.className = className;
        el.textContent = text || "";
        return el;
    }

    /** The text holds several links. An attacker can write all of it, so it stays text. */
    function choose(data) {
        const list = element("ul", "rows");
        for (const link of data.links) {
            const row = element("li"), text = element("span"), scan = element("button", "copy", "Scan");
            text.append(element("code", "", link.defanged));
            if (link.unpacked) text.append(element("span", "note", `Unpacked from ${link.unpacked}`));
            scan.type = "button";
            scan.addEventListener("click", () => start(link.pasted, data.alert));
            row.append(text, scan);
            list.append(row);
        }
        const all = element("button", "pill", "Send all to Bulk Scan");
        all.type = "button";
        all.addEventListener("click", () => {
            try { sessionStorage.setItem("socbox-bulk", input.value); } catch { /* paste it there */ }
            location.href = "/bulk";
        });
        const actions = element("div", "actions");
        actions.append(all);
        choice.replaceChildren(element("h2", "", `${data.links.length} links found. Which one?`), list);
        if (data.left_out.length) {
            choice.append(element("p", "note", `Left out, links of the alert portal: ${data.left_out.join(", ")}`));
        }
        choice.append(actions);
        choice.hidden = false;
    }

    async function start(text, alert) {
        busy(true);
        error.hidden = choice.hidden = true;
        try {
            // human_present: somebody watches this scan and can solve a CAPTCHA in the live viewer.
            const { scan_id } = await send("/api/scan", { url: text, alert, human_present: true });
            location.href = `/results/${scan_id}?stream=1`;
        } catch (problem) {
            busy(false);
            if (problem.data?.links) { choose(problem.data); return; }
            error.textContent = problem.data ? problem.message : "SOC Box doesn't answer.";
            error.hidden = false;
        }
    }

    form.addEventListener("submit", (event) => {
        event.preventDefault();
        if (input.value.trim()) start(input.value);
    });
    // Enter scans, Shift+Enter makes a new line.
    input.addEventListener("keydown", (event) => {
        if (event.key !== "Enter" || event.shiftKey || event.isComposing) return;
        event.preventDefault();
        form.requestSubmit();
    });
    // Coming back with the browser's back button
    addEventListener("pageshow", () => busy(false));
})();
