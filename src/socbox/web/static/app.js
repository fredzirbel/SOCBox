// What all pages share: copy buttons, enlarged screenshots, and a few helpers.
"use strict";

const $ = (id) => document.getElementById(id);

/** Make text safe for HTML and for a quoted attribute. */
const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/** Same as defang.py: only the dots of the host, and none twice. */
function defang(url) {
    const [, scheme = "", host, rest] = String(url || "")
        .replace(/^http(s?):\/\//i, "hxxp$1://").replace(/^ftp:\/\//i, "fxp://")
        .match(/^([a-z]+:\/\/)?([^/?#]*)([\s\S]*)$/i);
    return scheme + host.replace(/\[?\.\]?/g, "[.]") + rest;
}

/** Send JSON. An answer that holds an error becomes one. */
async function send(url, body) {
    const response = await fetch(url, body && {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
    const data = await response.json();
    if (data.error) throw Object.assign(new Error(data.error), { data, refused: response.status === 400 });
    return data;
}

async function copyText(text) {
    if (navigator.clipboard) return navigator.clipboard.writeText(text);
    // Browsers offer the clipboard only over HTTPS and on localhost.
    const box = document.createElement("textarea");
    box.value = text;
    document.body.append(box);
    box.select();
    const done = document.execCommand("copy");
    box.remove();
    if (!done) throw new Error("not allowed");
}

/** Show *words* on a button for a moment. */
function answer(button, words) {
    const before = button.dataset.words ??= button.textContent;
    button.textContent = words;
    clearTimeout(button.timer);
    button.timer = setTimeout(() => { button.textContent = before; }, 1300);
}

document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-copy], [data-copy-from]");
    if (button) {
        const from = $(button.dataset.copyFrom);
        copyText(from ? from.value ?? from.textContent : button.dataset.copy)
            .then(() => answer(button, "Copied"), () => answer(button, "Not allowed here"));
        return;
    }
    const shot = event.target.closest(".shot"), zoom = $("zoom");
    if (shot) {
        zoom.querySelector("img").src = shot.querySelector("img").src;
        zoom.showModal();
    } else if (event.target.closest("#zoom")) {
        zoom.close();
    }
});
