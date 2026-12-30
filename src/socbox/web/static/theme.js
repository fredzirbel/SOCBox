// Light or dark. It runs in the head, before anything is drawn, so nothing flashes.
"use strict";
(() => {
    const root = document.documentElement;
    const show = (theme) => root.setAttribute("data-theme", theme);
    try { show(localStorage.getItem("socbox-theme") === "dark" ? "dark" : "light"); } catch { show("light"); }
    document.addEventListener("click", (event) => {
        if (!event.target.closest("#theme-toggle")) return;
        const next = root.dataset.theme === "dark" ? "light" : "dark";
        show(next);
        try { localStorage.setItem("socbox-theme", next); } catch { /* it holds for this page */ }
    });
})();
