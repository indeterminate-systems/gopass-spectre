// Runs in the page's own JavaScript world, before any page script. It
// replaces navigator.credentials.create/get for publicKey requests and hands
// them to bridge.js. Everything the page learns of a failure is the
// DOMException name; anything gopass does not handle goes to the browser's own
// WebAuthn implementation.
(() => {
  "use strict";

  if (window.top !== window) return; // Only top-level documents; frames use the browser's own WebAuthn.
  if (!window.isSecureContext || !navigator.credentials || !window.PublicKeyCredential) return;

  const TAG = "gopass-passkeys";
  const creds = navigator.credentials;
  const origCreate = creds.create.bind(creds);
  const origGet = creds.get.bind(creds);
  const userActivation = navigator.userActivation;
  const postMessage = window.postMessage.bind(window);
  const randomUUID = crypto.randomUUID.bind(crypto);
  const pending = new Map();

  // ---- base64url <-> ArrayBuffer ----
  const toB64u = (buf) => {
    const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    let s = "";
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const fromB64u = (s) => {
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  };
  const isBuf = (v) => v instanceof ArrayBuffer || ArrayBuffer.isView(v);

  // Options to their JSON form. Web IDL conversions as gopass-jsonapi asks.
  const optionsToJSON = (pk, kind) => {
    const conv = (v) => {
      if (isBuf(v)) return toB64u(v);
      if (Array.isArray(v)) return v.map(conv);
      if (v && typeof v === "object") {
        const o = {};
        for (const [k, x] of Object.entries(v)) if (x !== undefined) o[k] = conv(x);
        return o;
      }
      return v;
    };
    const out = conv(pk);
    if (pk.timeout !== undefined) out.timeout = Number(pk.timeout) >>> 0;
    if (kind === "create" && Array.isArray(out.pubKeyCredParams)) {
      out.pubKeyCredParams = out.pubKeyCredParams.map((p) => ({ ...p, alg: Number(p.alg) | 0 }));
    }
    return out;
  };

  // A PublicKeyCredential the page can use like a real one.
  const toCredential = (json) => {
    const r = json.response;
    const proto = r.attestationObject ? AuthenticatorAttestationResponse.prototype : AuthenticatorAssertionResponse.prototype;
    const response = Object.create(proto);
    const def = (o, k, v) => Object.defineProperty(o, k, { value: v, enumerable: true });

    def(response, "clientDataJSON", fromB64u(r.clientDataJSON));
    if (r.attestationObject) {
      def(response, "attestationObject", fromB64u(r.attestationObject));
      def(response, "getTransports", () => [...(r.transports || [])]);
      def(response, "getAuthenticatorData", () => fromB64u(r.authenticatorData));
      def(response, "getPublicKey", () => (r.publicKey ? fromB64u(r.publicKey) : null));
      def(response, "getPublicKeyAlgorithm", () => r.publicKeyAlgorithm);
    } else {
      def(response, "authenticatorData", fromB64u(r.authenticatorData));
      def(response, "signature", fromB64u(r.signature));
      def(response, "userHandle", r.userHandle ? fromB64u(r.userHandle) : null);
    }

    const cred = Object.create(PublicKeyCredential.prototype);
    def(cred, "id", json.id);
    def(cred, "rawId", fromB64u(json.rawId));
    def(cred, "type", json.type);
    def(cred, "authenticatorAttachment", json.authenticatorAttachment ?? null);
    def(cred, "response", response);
    def(cred, "getClientExtensionResults", () => structuredClone(json.clientExtensionResults || {}));
    def(cred, "toJSON", () => structuredClone(json));
    return cred;
  };

  window.addEventListener("message", (ev) => {
    if (ev.source !== window || !ev.data || ev.data.tag !== TAG || ev.data.dir !== "toPage") return;
    const p = pending.get(ev.data.id);
    if (p) {
      pending.delete(ev.data.id);
      p(ev.data.result);
    }
  });

  const ask = (kind, options, signal) =>
    new Promise((resolve, reject) => {
      const id = randomUUID();
      if (signal?.aborted) return reject(signal.reason ?? new DOMException("aborted", "AbortError"));
      signal?.addEventListener("abort", () => {
        if (!pending.delete(id)) return;
        postMessage({ tag: TAG, dir: "toExt", id, cancel: true }, window.location.origin);
        reject(signal.reason ?? new DOMException("aborted", "AbortError"));
      }, { once: true });
      pending.set(id, resolve);
      postMessage({ tag: TAG, dir: "toExt", id, kind, options }, window.location.origin);
    });

  const handle = async (kind, opts, orig) => {
    const res = await ask(kind, optionsToJSON(opts.publicKey, kind), opts.signal);
    if (res && res.credential) return toCredential(res.credential);
    if (!res || res.fallback) return orig(opts);
    throw new DOMException("The operation either timed out or was not allowed.", res.error_name || "NotAllowedError");
  };

  const create = function create(opts) {
    if (!opts || !opts.publicKey) return origCreate(opts);
    // Creating a passkey needs a user activation, as in the browser.
    if (userActivation && !userActivation.isActive) return origCreate(opts);
    return handle("create", opts, origCreate);
  };
  const get = function get(opts) {
    if (!opts || !opts.publicKey || opts.mediation === "conditional") return origGet(opts);
    return handle("get", opts, origGet);
  };

  Object.defineProperty(creds, "create", { value: create, configurable: true, writable: true });
  Object.defineProperty(creds, "get", { value: get, configurable: true, writable: true });
})();
