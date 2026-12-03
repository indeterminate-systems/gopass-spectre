// Background script: talks to the native host (gopass-jsonapi, or
// gopass-spectre jsonapi listen in front of it) with one native port per
// request, so that a page that goes away cancels the request.
"use strict";

const api = globalThis.browser ?? globalThis.chrome;
const HOST = "com.justwatch.gopass";

const fail = (name, fallback = false) => ({ error_name: name, fallback });

// The origin comes from the browser: the URL of the top-level frame that the
// content script runs in, as the browser reports it. Never from the page.
const originOf = (sender) => {
  if (sender?.frameId !== 0 || !sender.url) return null;
  let u;
  try {
    u = new URL(sender.url);
  } catch {
    return null;
  }
  const local = u.hostname === "localhost" || u.hostname.endsWith(".localhost");
  if (u.protocol !== "https:" && !(u.protocol === "http:" && local)) return null;
  return u.origin;
};

// One native request. Returns the response; cancel() disconnects the host,
// which makes gopass-jsonapi take its consent dialog down.
const native = (msg) => {
  const np = api.runtime.connectNative(HOST);
  let cancel;
  const promise = new Promise((resolve) => {
    let done = false;
    const finish = (r) => {
      if (done) return;
      done = true;
      try {
        np.disconnect();
      } catch {}
      resolve(r);
    };
    cancel = () => finish(fail("NotAllowedError"));
    np.onMessage.addListener(finish);
    np.onDisconnect.addListener(() => {
      const err = api.runtime.lastError?.message || np.error?.message;
      if (err) console.warn("gopass native host:", err);
      finish(fail("NotAllowedError", true));
    });
    np.postMessage(msg);
  });
  return { promise, cancel };
};

api.runtime.onConnect.addListener((port) => {
  if (port.name !== "passkey") return;

  let current = null;
  let gone = false;
  let choose = null;
  port.onDisconnect.addListener(() => {
    gone = true;
    current?.cancel();
    choose?.(null);
  });

  const call = async (msg) => {
    current = native(msg);
    const r = await current.promise;
    current = null;
    return r;
  };

  // Ask the page's content script to let the user pick an account.
  const pick = (labels) =>
    new Promise((resolve) => {
      choose = resolve;
      port.postMessage({ choose: labels });
    });

  port.onMessage.addListener(async (msg) => {
    if (msg && "choice" in msg) {
      choose?.(msg.choice);
      choose = null;
      return;
    }

    const origin = originOf(port.sender);
    if (!origin || !msg || typeof msg.options !== "object" || msg.options === null) {
      port.postMessage(fail("NotAllowedError", true));
      return;
    }

    let result;
    if (msg.kind === "create") {
      result = await call({ type: "passkeyCreate", origin, options: msg.options });
    } else if (msg.kind === "get") {
      const q = await call({ type: "passkeyQuery", origin, options: msg.options });
      let id = null;
      if (!q.credentials) {
        result = q;
      } else if (q.credentials.length === 1) {
        id = q.credentials[0].id;
      } else {
        const n = await pick(q.credentials.map((c) => c.user_display_name || c.user_name || c.entry));
        if (Number.isInteger(n) && n >= 0 && n < q.credentials.length) id = q.credentials[n].id;
        else result = fail("NotAllowedError");
      }
      if (id && !gone) result = await call({ type: "passkeyGet", origin, credential_id: id, options: msg.options });
    } else {
      result = fail("NotAllowedError", true);
    }

    if (gone || !result) return;
    if (result.warning) console.warn("gopass:", result.warning);
    if (result.error) console.info("gopass:", result.error); // for the user; the page only gets error_name

    try {
      port.postMessage(
        result.credential
          ? { credential: result.credential }
          : fail(result.error_name || "NotAllowedError", !!result.fallback),
      );
    } catch {
      // the page went away
    }
  });
});
