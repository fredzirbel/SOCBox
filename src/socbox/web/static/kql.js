// The KQL tool: queries for pasted indicators.
"use strict";
(() => {
    const names = { ips: "IPs", domains: "Domains", urls: "URLs", sha256: "SHA256", sha1: "SHA1", md5: "MD5", emails: "Emails" };
    const form = $("kql-form"), button = form.querySelector("button"), status = $("kql-status");

    const card = (q, i) => `<section class="card new">
        <div class="head"><h2>${esc(q.name)} - ${esc(q.platform)}</h2>
        <button type="button" class="copy" data-copy-from="query-${i}">Copy</button></div>
        <p class="note">${esc(q.description)}</p><pre id="query-${i}" tabindex="0">${esc(q.query)}</pre></section>`;

    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const text = form.elements.text.value.trim();
        if (!text) return;
        button.disabled = true;
        status.textContent = "";
        try {
            const { queries, indicators } = await send("/api/tools/kql", { text });
            const found = Object.keys(names).filter((k) => indicators[k]?.length)
                .map((k) => `${names[k]}: ${indicators[k].length}`);
            status.textContent = found.join(", ") || "There are no indicators in this text.";
            $("results").innerHTML = queries.map(card).join("");
        } catch (problem) {
            status.textContent = problem.data ? problem.message : "SOC Box doesn't answer.";
        }
        button.disabled = false;
    });
})();
