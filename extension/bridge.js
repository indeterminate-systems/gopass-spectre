// Isolated content script: relays requests between the page (inject.js) and
// the background script, and shows the account picker. The background script
// takes the origin from the browser, never from the page.
(() => {
  "use strict";

  if (window.top !== window) return;

  const TAG = "gopass-passkeys";
  const api = globalThis.browser ?? globalThis.chrome;
  const ports = new Map();

  const reply = (id, result) => window.postMessage({ tag: TAG, dir: "toPage", id, result }, window.location.origin);

  window.addEventListener("message", (ev) => {
    const d = ev.data;
    if (ev.source !== window || !d || d.tag !== TAG || d.dir !== "toExt" || typeof d.id !== "string") return;

    if (d.cancel) {
      ports.get(d.id)?.disconnect();
      ports.delete(d.id);
      return;
    }

    if (d.kind !== "create" && d.kind !== "get") return;

    // One port per request; disconnecting it cancels the request in gopass.
    const port = api.runtime.connect({ name: "passkey" });
    ports.set(d.id, port);
    port.onMessage.addListener((msg) => {
      if (msg && Array.isArray(msg.choose)) {
        const list = msg.choose.map((l, i) => `${i + 1}: ${l}`).join("\n");
        const n = Number.parseInt(window.prompt(`gopass: sign in as which account?\n${list}`) ?? "", 10);
        port.postMessage({ choice: Number.isInteger(n) ? n - 1 : null });
        return;
      }
      ports.delete(d.id);
      port.disconnect();
      reply(d.id, msg);
    });
    port.onDisconnect.addListener(() => {
      if (ports.delete(d.id)) reply(d.id, { error_name: "NotAllowedError", fallback: false });
    });
    port.postMessage({ kind: d.kind, options: d.options });
  });
})();
