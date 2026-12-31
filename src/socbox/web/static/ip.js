// The IP tool: one card for each address, with what the sources say.
"use strict";
(() => {
    const form = $("ip-form"), button = form.querySelector("button"), status = $("ip-status");
    const defangIp = (ip) => String(ip || "").replace(/\./g, "[.]").replace(/:/g, "[:]");
    const place = (...parts) => parts.filter(Boolean).join(", ");
    const day = (iso) => Number.isNaN(Date.parse(iso)) ? iso : new Date(iso)
        .toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric", timeZone: "UTC" });
    const row = (name, value) => value === "" || value == null ? ""
        : `<div><span>${esc(name)}</span><b>${esc(value)}</b></div>`;
    const link = (url) => url ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">Open</a>` : "";

    /** One source: what it says, or why it says nothing. */
    function source(name, s, body, missing = "No API key") {
        const problem = !s || s.configured === false ? missing : s.error || (s.found === false && "Doesn't know it");
        return `<div><h3>${name}</h3>${problem ? `<p class="note">${esc(problem)}</p>` : body(s)}</div>`;
    }
    const says = (level, words) => `<p class="v ${level}">${esc(words)}</p>`;

    const virustotal = (s) => says(s.detections > 2 ? "bad" : s.detections ? "unsure" : "fine", `${s.detections || 0} of ${s.total_engines || 0} engines`) +
        row("Reputation", s.reputation) + row("AS owner", s.as_owner) + row("ASN", s.asn && `AS${s.asn}`) +
        row("Country", s.country) + row("Network", s.network) + link(s.link);
    const abuseipdb = (s) => says(s.confidence >= 50 ? "bad" : s.confidence ? "unsure" : "fine", `Abuse confidence: ${s.confidence || 0}%`) +
        row("Reports (90 days)", s.total_reports) + row("ISP", s.isp) + row("Usage", s.usage_type) + row("Domain", s.domain) +
        row("Country", s.country) + row("Tor exit", s.is_tor ? "Yes" : "") + row("Last report", day(s.last_reported)) + link(s.link);
    const ipinfo = (s) => row("Organization", s.org) + row("Host name", s.hostname) + row("Location", place(s.city, s.region, s.country)) +
        row("Coordinates", s.loc) + row("Time zone", s.timezone) + link(s.link);

    const linkText = (r) => (r.osint_links || []).map((l) => `${l.name}: ${l.url}`);

    function reportText(r) {
        const { virustotal: vt, abuseipdb: abuse, ipinfo: info } = r.sources || {};
        const lines = [`IP: ${defangIp(r.ip)}`];
        if (vt?.found) lines.push(`VirusTotal: ${vt.detections || 0}/${vt.total_engines || 0} engines; AS owner ${vt.as_owner || "?"}; country ${vt.country || "?"}`);
        if (abuse?.found) lines.push(`AbuseIPDB: ${abuse.confidence || 0}% confidence, ${abuse.total_reports || 0} reports; ISP ${abuse.isp || "?"}; usage ${abuse.usage_type || "?"}`);
        if (info?.found) lines.push(`IPinfo: ${info.org || "?"}; ${place(info.city, info.region, info.country)}`);
        return [...lines, ...linkText(r)].join("\n");
    }

    function card(r) {
        const copy = (text, words) => `<button type="button" class="copy" data-copy="${esc(text)}">${words}</button>`;
        const head = (more) => `<div class="head"><h2>${esc(defangIp(r.ip))}</h2>${more}</div>`;
        if (r.valid === false) return `<section class="card new">${head("")}<p class="note">This is no IP address.</p></section>`;
        if (r.public === false) return `<section class="card new">${head(copy(r.ip, "Copy"))}<p class="note">${esc(r.note || "Not a public address.")}</p></section>`;
        const s = r.sources || {};
        const links = (r.osint_links || []).map((l) => `<a href="${esc(l.url)}" target="_blank" rel="noopener noreferrer">${esc(l.name)}</a>`);
        return `<section class="card new">${head(copy(r.ip, "Copy") + copy(reportText(r), "Copy report"))}
            <div class="sources">${source("VirusTotal", s.virustotal, virustotal)}${source("AbuseIPDB", s.abuseipdb, abuseipdb)}
            ${source("IPinfo", s.ipinfo, ipinfo, "Not available")}</div>
            ${links.length ? `<div class="actions">${links.join("")}${copy(linkText(r).join("\n"), "Copy links")}</div>` : ""}</section>`;
    }

    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const text = form.elements.text.value.trim();
        if (!text) return;
        button.disabled = true;
        status.textContent = "Asking the sources\u2026";
        try {
            const { results } = await send("/api/enrich/ip", { text });
            status.textContent = `IP addresses: ${results.length}`;
            $("results").innerHTML = results.map(card).join("");
        } catch (problem) {
            status.textContent = problem.data ? problem.message : "SOC Box doesn't answer.";
        }
        button.disabled = false;
    });

    // Only on the empty page
    const example = $("example"), field = form.elements.text;
    const offer = () => { example.hidden = field.value !== ""; };
    example.addEventListener("click", () => {
        field.value = example.dataset.text;
        offer();
        form.requestSubmit();
    });
    field.addEventListener("input", offer);
    offer();
})();
