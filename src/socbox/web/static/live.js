// A running scan: its steps, the screens, and the live browser if there is a CAPTCHA.
"use strict";
(() => {
    const { scanId, bulkId } = $("progress").dataset;
    const source = new EventSource(`/stream/${encodeURIComponent(scanId)}`);
    const steps = [...$("steps").children];
    let address = "", verdict = "", failed = false, current = 0;

    const say = (text) => { $("progress-text").textContent = text; };
    const on = (name, act) => source.addEventListener(name, (event) => act(event.data ? JSON.parse(event.data) : {}));

    /** Mark step *n* as the one that runs. It never goes back. */
    function step(n) {
        current = Math.max(current, n);
        steps.forEach((el, i) => { el.className = i < current ? "done" : i === current ? "now" : ""; });
    }

    // Asked for once, for the message when a scan needs a person or is done.
    if (window.Notification && Notification.permission === "default") Notification.requestPermission();
    function notify(title, body) {
        if (window.Notification && Notification.permission === "granted") {
            // Phones have the class, but refuse to make one like this.
            try { new Notification(title, { body, tag: `socbox-scan-${scanId}` }); } catch { /* no message */ }
        }
    }

    function openReport() {
        source.close();
        location.replace(`/results/${encodeURIComponent(scanId)}${bulkId ? `?bulk=${encodeURIComponent(bulkId)}` : ""}`);
    }

    on("metadata", (data) => {
        address = defang(data.url);
        $("progress-url").textContent = address;
    });
    on("screenshot", () => step(1));
    on("feed_results", () => step(2));
    on("score", (data) => { verdict = data.risk_category; step(3); });

    on("multi_screenshots", ({ screens }) => {
        const grid = $("shots");
        (screens || []).slice(grid.children.length).forEach((screen) => {
            // The page chooses its address and the names of its buttons, so all of it is text.
            const item = $("shot-template").content.cloneNode(true);
            item.querySelector(".shot-label").textContent = screen.action || "Opened the link";
            item.querySelector(".mono").textContent = defang(screen.url);
            Object.assign(item.querySelector("img"), {
                src: `/screenshots/${encodeURIComponent(screen.filename)}`,
                alt: `Screenshot ${grid.children.length + 1}`,
            });
            grid.append(item);
        });
        $("screens").hidden = false;
    });

    on("action_required", (data) => {
        const panel = $("viewer"), frame = panel.querySelector("iframe");
        if (data.kind === "captcha_done") {
            panel.hidden = true;
            frame.src = "about:blank";  // ends the live connection
            say("The scan goes on.");
            return;
        }
        const name = data.provider || "CAPTCHA";
        notify("SOC Box: action required", `Solve the ${name} for ${defang(data.url)}`);
        // Only a scan with a person in front of it has a viewer.
        if (!data.view_url) { say(`A CAPTCHA (${name}) hides the page.`); return; }
        say("Solve the CAPTCHA below to go on.");
        panel.querySelector("h2").textContent = `Solve the ${name} to continue`;
        if (frame.src !== data.view_url) frame.src = data.view_url;
        panel.hidden = false;
        panel.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
    });

    on("error", (data) => {
        if (!data.message) return;  // the connection broke, and the browser tries again
        failed = true;
        source.close();
        steps.forEach((el) => el.classList.remove("now"));
        $("progress").querySelector("h1").textContent = "The scan failed";
        say(data.message);
    });
    on("already_complete", openReport);
    on("complete", () => {
        source.close();
        if (failed) return;
        if (document.hidden) notify(`SOC Box: ${verdict || "Scan complete"}`, address);
        openReport();
    });
})();
