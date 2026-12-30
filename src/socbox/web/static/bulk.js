// Bulk scan: many links, a few at a time, each with its own row.
"use strict";
(() => {
    const table = $("bulk-rows"), startButton = $("bulk-start"), area = $("bulk-text"), error = $("bulk-error");
    const MAX_CONCURRENT = Number($("bulk").dataset.maxConcurrent), MAX_LINKS = Number($("bulk").dataset.maxLinks);
    // Every scan reports about this many checks. It only moves the bar.
    const CHECKS = 8;
    const LEVELS = {
        "Malicious": "bad", "Malicious File Download": "bad", "Suspicious File Download": "unsure",
        "Uncertain": "unsure", "Nothing Found": "fine",
    };
    let session = { bulk_id: "", urls: [], results: [], created: "" };
    let alertFields = null;  // affected user, sender, ... of the pasted alert
    let next = 0, active = 0, saving = false, saveAgain = false;

    // --- Rows ---

    function addRow(url, note) {
        const row = $("row-template").content.cloneNode(true).firstElementChild;
        row.querySelector(".number").textContent = table.children.length + 1;
        row.querySelector("code").textContent = url;
        row.querySelector(".note").textContent = note;
        table.append(row);
    }
    const cell = (i, name) => table.children[i].querySelector(`.${name}`);

    function status(i, words, part = null) {
        cell(i, "status").firstElementChild.textContent = words;
        const bar = cell(i, "bar");
        bar.hidden = part === null;
        bar.firstElementChild.style.transform = `scaleX(${part || 0})`;
    }

    function showResult(i, result) {
        if (result.error) { status(i, "Error"); return; }
        status(i, "Done");
        const verdict = result.risk_category || "Unknown", level = LEVELS[verdict];
        cell(i, "verdict").textContent = verdict;
        if (level) cell(i, "verdict").classList.add(level);
        cell(i, "confidence").textContent = result.confidence ? `${Math.round(result.confidence)}%` : "-";
        if (result.scan_id) {
            const link = cell(i, "view");
            link.href = `/results/${encodeURIComponent(result.scan_id)}?bulk=${encodeURIComponent(session.bulk_id)}`;
            link.hidden = false;
        }
    }

    function showProgress() {
        const done = session.results.filter(Boolean).length, all = session.urls.length;
        $("bulk-status").textContent = `${done} of ${all} done`;
        $("bulk-bar").style.transform = `scaleX(${all ? done / all : 0})`;
        $("bulk-progress").hidden = false;
        $("bulk-actions").hidden = done < all;
        return done >= all;
    }

    // --- The session on the server, so that a reload finds it again ---

    async function save() {
        saveAgain = true;
        if (saving) return;
        saving = true;
        while (saveAgain) {
            saveAgain = false;
            try { await send("/api/bulk", session); } catch { /* the scans go on without it */ }
        }
        saving = false;
    }

    // --- Scanning ---

    function launch() {
        while (active < MAX_CONCURRENT && next < session.urls.length) {
            active++;
            scan(next++, 1);
        }
    }

    function finish(i, result) {
        session.results[i] = result;
        showResult(i, result);
        active--;
        save();
        if (showProgress()) {
            startButton.disabled = area.disabled = false;
            notify();
        }
        launch();
    }

    async function scan(i, retries) {
        status(i, "Scanning", 0);
        // A lookup that failed once often works a moment later.
        const fail = () => {
            if (!retries) { finish(i, { error: true }); return; }
            status(i, "Trying again", 0);
            setTimeout(scan, 1200, i, retries - 1);
        };
        let scanId;
        try {
            scanId = (await send("/api/scan", { url: session.urls[i], alert: alertFields })).scan_id;
        } catch (problem) {
            if (!problem.refused) { fail(); return; }
            // A refused link, such as a private address, stays refused.
            cell(i, "note").textContent = problem.message;
            finish(i, { error: true });
            return;
        }
        const source = new EventSource(`/stream/${encodeURIComponent(scanId)}`);
        let result = { scan_id: scanId, risk_category: "Unknown", confidence: 0 }, checks = 0;
        const on = (name, act) => source.addEventListener(name, act);
        on("analyzer", () => status(i, "Scanning", Math.min(1, ++checks / CHECKS)));
        // Bulk doesn't wait for a person. The button scans this link again, with the live viewer.
        on("action_required", () => { cell(i, "solve").hidden = false; });
        on("score", (event) => {
            const data = JSON.parse(event.data);
            result = { scan_id: scanId, risk_category: data.risk_category, confidence: data.confidence };
        });
        on("complete", () => { source.close(); finish(i, result); });
        on("already_complete", async () => {
            source.close();
            try {
                const { report } = await send(`/api/results/${encodeURIComponent(scanId)}`);
                finish(i, { scan_id: scanId, risk_category: report.risk_category, confidence: report.confidence });
            } catch { fail(); }
        });
        on("error", (event) => {
            if (!event.data) return;  // the connection broke, and the browser tries again
            source.close();
            fail();
        });
    }

    async function solve(i) {
        try {
            const { scan_id } = await send("/api/scan", { url: session.urls[i], alert: alertFields, human_present: true });
            open(`/results/${encodeURIComponent(scan_id)}?stream=1`, "_blank");
        } catch (problem) {
            cell(i, "note").textContent = problem.message;
        }
    }
    table.addEventListener("click", (event) => {
        if (event.target.closest(".solve")) solve([...table.children].indexOf(event.target.closest("tr")));
    });

    /** One message for the whole batch, if the analyst looks at something else. */
    function notify() {
        if (!document.hidden || !window.Notification || Notification.permission !== "granted") return;
        const bad = session.results.filter((r) => r.risk_category?.startsWith("Malicious")).length;
        const errors = session.results.filter((r) => r.error).length;
        const body = `${session.urls.length} links scanned, ${bad} malicious, ${errors} with an error`;
        // Phones have the class, but refuse to make one like this.
        try { new Notification("SOC Box: bulk scan done", { body }); } catch { /* no message */ }
    }

    startButton.addEventListener("click", async () => {
        const text = area.value.trim();
        if (!text) return;
        if (window.Notification && Notification.permission === "default") Notification.requestPermission();
        error.hidden = true;
        startButton.disabled = true;
        try {
            const data = await send("/api/alert", { text });
            if (data.links.length > MAX_LINKS) {
                throw new Error(`The text holds ${data.links.length} links. A batch can have ${MAX_LINKS}.`);
            }
            alertFields = data.alert;
            session = {
                bulk_id: Array.from(crypto.getRandomValues(new Uint8Array(6)), (b) => b.toString(16).padStart(2, "0")).join(""),
                // As they were pasted, so that the report can say what was unpacked
                urls: data.links.map((link) => link.pasted),
                results: data.links.map(() => null),
                created: new Date().toISOString(),
            };
            next = active = 0;
            history.replaceState(null, "", `/bulk?id=${session.bulk_id}`);
            table.replaceChildren();
            for (const link of data.links) addRow(link.defanged, link.unpacked && `Unpacked from ${link.unpacked}`);
            area.disabled = true;
            showProgress();
            save();
            launch();
        } catch (problem) {
            startButton.disabled = false;
            error.textContent = problem instanceof TypeError ? "SOC Box doesn't answer." : problem.message;
            error.hidden = false;
        }
    });

    $("feed-import").addEventListener("click", async (event) => {
        const button = event.target, message = $("feed-message");
        const query = new URLSearchParams({
            source: $("feed-source").value, limit: $("feed-limit").value || "15", tag: $("feed-tag").value.trim(),
        });
        button.disabled = true;
        message.textContent = "Asking the feed\u2026";
        try {
            const { urls } = await send(`/api/feeds/import?${query}`);
            area.value = [area.value.trim(), ...urls].filter(Boolean).join("\n");
            message.textContent = `Links added: ${urls.length}`;
        } catch (problem) {
            message.textContent = problem.message;
        }
        button.disabled = false;
    });

    $("bulk-copy").addEventListener("click", async (event) => {
        const button = event.target, scans = session.results.filter((r) => r?.scan_id);
        try {
            const reports = await Promise.all(scans.map((r) => send(`/api/results/${encodeURIComponent(r.scan_id)}`)));
            await copyText(reports.map((data) => data.escalation).join("\n\n---\n\n"));
            answer(button, "Copied");
        } catch {
            answer(button, "That didn't work");
        }
    });

    // --- What was there before ---

    // A text with several links, sent over from the start page
    try {
        area.value = sessionStorage.getItem("socbox-bulk") || area.value;
        sessionStorage.removeItem("socbox-bulk");
    } catch { /* nothing was sent */ }

    const saved = JSON.parse($("bulk-saved").textContent);
    if (saved?.urls.length) {
        session = { ...saved, results: saved.urls.map((_, i) => saved.results[i] || null) };
        for (const url of session.urls) addRow(defang(url), "");
        session.results.forEach((result, i) => { if (result) showResult(i, result); });
        showProgress();
        area.value = session.urls.join("\n");
    }
})();
