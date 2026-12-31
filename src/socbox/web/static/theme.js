// Light or dark: what the device is set to, until somebody presses the button.
// It runs in the head, before anything is drawn, so nothing flashes.
"use strict";
(() => {
    const KEY = "socbox-theme", root = document.documentElement;
    const device = matchMedia("(prefers-color-scheme: dark)");
    let chosen = null;
    try { chosen = localStorage.getItem(KEY); } catch { /* blocked: go by the device */ }
    const wanted = () => chosen === "dark" || (chosen !== "light" && device.matches) ? "dark" : "light";
    const show = () => { root.dataset.theme = wanted(); };

    function change() {
        if (root.dataset.theme === wanted()) return;
        if (!document.startViewTransition) { show(); return; }
        root.toggleAttribute("data-fading", true);
        const fade = document.startViewTransition(show);
        fade.ready.catch(() => {});  // skipped, such as in a hidden tab
        fade.finished.finally(() => root.removeAttribute("data-fading"));
    }

    show();
    device.addEventListener("change", change);  // some devices turn dark in the evening
    addEventListener("storage", (event) => {    // another tab changed it
        if (event.key !== KEY) return;
        chosen = event.newValue;
        change();
    });
    document.addEventListener("click", (event) => {
        if (!event.target.closest("#theme-toggle")) return;
        chosen = root.dataset.theme === "dark" ? "light" : "dark";
        try { localStorage.setItem(KEY, chosen); } catch { /* it holds for this page */ }
        change();
    });
})();
