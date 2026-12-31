// The finished report: the user in the queries, and the escalation.
"use strict";
(() => {
    const card = $("escalation"), form = $("asks"), area = $("escalation-text");
    const status = $("escalation-status"), edited = $("edited");
    const scan = encodeURIComponent(card.dataset.scanId);

    $("kql-form").addEventListener("submit", async (event) => {
        event.preventDefault();
        const user = $("kql-user").value.trim();
        try {
            const data = await send(`/api/kql/${scan}?user=${encodeURIComponent(user)}`);
            // The user changes the text of the queries and where they run, not which ones there are.
            data.kql_queries.forEach((q, i) => {
                $(`kql-${i}`).textContent = q.query;
                $(`kql-at-${i}`).textContent = `- ${q.platform}`;
            });
            $("kql-status").textContent = user ? "Filled in" : "Everybody who clicked";
        } catch {
            $("kql-status").textContent = "That didn't work";
        }
    });

    // The server writes the text. What the analyst changed in it by hand is never lost silently.
    let written = area.defaultValue, latest = written;

    function show(data) {
        $("priority").textContent = `${data.priority} Priority`;
        $("priority-reason").textContent = data.priority_reason;
        latest = data.escalation;
        if (area.value === written) area.value = written = latest;
        edited.hidden = latest === written;
    }

    $("write-again").addEventListener("click", () => {
        area.value = written = latest;
        edited.hidden = true;
        area.focus();
    });

    function answers() {
        const all = { requested: [] };
        for (const field of form.elements) {
            if (field.type === "radio" && field.checked) all[field.name] = field.value;
            if (field.type === "number") all[field.name] = field.value === "" ? null : Number(field.value);
            if (field.type === "checkbox" && field.checked) all.requested.push(field.value);
        }
        return all;
    }

    // One request at a time, so that an old answer never replaces a newer one.
    let busy = false, again = false;
    async function save() {
        again = true;
        if (busy) return;
        busy = true;
        while (again) {
            again = false;
            try {
                show(await send(`/api/escalation/${scan}`, { answers: answers() }));
                status.textContent = "";
            } catch (problem) {
                status.textContent = `Not saved: ${problem.data ? problem.message : "SOC Box doesn't answer"}`;
            }
        }
        busy = false;
    }
    form.addEventListener("input", save);
    form.addEventListener("submit", (event) => event.preventDefault());

    $("said").addEventListener("click", async (event) => {
        const button = event.target.closest("[data-disposition]");
        if (!button) return;
        try {
            show(await send(`/api/v1/scan/${scan}/disposition`, {
                disposition: button.dataset.disposition, note: $("conclusion").value,
            }));
            for (const b of $("said").querySelectorAll("[data-disposition]")) b.ariaPressed = b === button;
            status.textContent = `Saved: ${button.textContent}`;
        } catch {
            status.textContent = "Not saved";
        }
    });
})();
