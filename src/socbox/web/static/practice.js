// The Practice page: which cases are done, and the answers after the learner has chosen.
"use strict";
(() => {
    const KEY = "socbox-practice";
    let done = [];
    try { done = [].concat(JSON.parse(localStorage.getItem(KEY)) ?? []); } catch { /* none, then */ }

    for (const note of document.querySelectorAll("[data-done]")) note.hidden = !done.includes(note.dataset.done);

    const form = $("case");
    if (!form) return;
    const fields = form.querySelectorAll("fieldset"), clues = form.querySelectorAll("[data-mark]");

    function show(on) {
        for (const answer of document.querySelectorAll(".answer")) answer.hidden = !on;
        for (const field of fields) field.disabled = on;
        $("compare").hidden = on;
    }

    /** Say how the learner marked the clues, if at all. */
    function compareMarks(chosen) {
        const marks = [...clues].map((clue, i) => [chosen.get(`clue-${i + 1}`), clue.dataset.mark]);
        const made = marks.filter(([mine]) => mine), same = made.filter(([mine, best]) => mine === best);
        return made.length ? `You marked ${made.length} of ${marks.length} clues, ${same.length} of them like here.` : "";
    }

    form.addEventListener("submit", (event) => {
        event.preventDefault();
        const chosen = new FormData(form);  // before the fields are disabled
        $("your-verdict").textContent = chosen.get("verdict");
        $("your-action").textContent = chosen.get("action");
        $("marks").textContent = compareMarks(chosen);
        show(true);
        $("said").textContent = "The answers are shown, also next to the clues and the first steps.";
        $("result-title").focus();
        try { localStorage.setItem(KEY, JSON.stringify([...new Set([...done, form.dataset.case])])); } catch { /* not kept */ }
    });

    $("again").addEventListener("click", () => {
        show(false);
        form.reset();
        $("said").textContent = "";
        form.querySelector("[name=verdict]").focus();
    });
})();
