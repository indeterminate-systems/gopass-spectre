// Browser end-to-end test of the passkey extension: Chromium with the
// unpacked extension, the native host (gopass-spectre jsonapi listen in front
// of gopass-jsonapi), a temporary gopass store and a pinentry that says yes.
// Needs: playwright, gopass, gopass-jsonapi and gopass-spectre on PATH.
//   node tests/browser/passkey.test.mjs
import { createRequire } from "node:module";
const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT_MODULE || "playwright");
import { execFileSync, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { createPublicKey, createHash, verify } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";

const here = path.dirname(new URL(import.meta.url).pathname);
const ext = path.resolve(here, "../../extension");
const EXT_ID = "cahnmgainippjaplhkhhgaflkhmnimpf"; // from the "key" in manifest.json
const which = (b) => execFileSync("sh", ["-c", `command -v ${b}`]).toString().trim();

const home = fs.mkdtempSync(path.join(os.tmpdir(), "gopass-passkey-e2e-"));
const env = { ...process.env, HOME: home, GOPASS_HOMEDIR: home, GOPASS_NO_NOTIFY: "true" };
const run = (cmd, args, input) => {
  const r = spawnSync(cmd, args, { env, input, cwd: home });
  if (r.status !== 0) throw new Error(`${cmd} ${args.join(" ")}: ${r.stderr}`);
  return r.stdout.toString();
};

// Dummy secrets only: the spk1 test vector inputs.
const vectors = JSON.parse(fs.readFileSync(path.resolve(here, "../../testdata/spk1-vectors.json"), "utf8"));
const SECRET = vectors.secret;

const checkSignature = (spkiB64, got) => {
  const key = createPublicKey({ key: Buffer.from(spkiB64, "base64url"), format: "der", type: "spki" });
  const signed = Buffer.concat([Buffer.from(got.authData), createHash("sha256").update(Buffer.from(got.clientDataJSON)).digest()]);
  return verify(key.asymmetricKeyType === "ed25519" ? null : "sha256", signed, key, Buffer.from(got.signature));
};

try {
  run("gopass", ["--yes", "setup", "--crypto", "plain", "--storage", "fs"]);

  // A pinentry that confirms, configured the way GnuPG users configure theirs.
  const pinlog = path.join(home, "pinentry.log");
  fs.mkdirSync(path.join(home, ".gnupg"), { recursive: true });
  fs.writeFileSync(path.join(home, ".gnupg", "gpg-agent.conf"), `pinentry-program ${path.join(here, "fake-pinentry")}\n`);

  // Native host wrapper and manifest, as "gopass-jsonapi configure" would write them.
  const wrapper = path.join(home, "gopass-host.sh");
  fs.writeFileSync(wrapper, `#!/bin/sh
export HOME='${home}' GOPASS_HOMEDIR='${home}' GOPASS_NO_NOTIFY=true FAKE_PINENTRY_LOG='${pinlog}' FAKE_PINENTRY_PIN='${SECRET}'
export PATH='${process.env.PATH}'
exec '${which("gopass-spectre")}' jsonapi listen
`, { mode: 0o700 });
  const manifest = JSON.stringify({
    name: "com.justwatch.gopass", description: "gopass", path: wrapper, type: "stdio",
    allowed_origins: [`chrome-extension://${EXT_ID}/`],
  });
  const userData = path.join(home, "chromium-profile");
  for (const dir of [path.join(home, ".config/chromium/NativeMessagingHosts"), path.join(userData, "NativeMessagingHosts")]) {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "com.justwatch.gopass.json"), manifest);
  }

  const page_html = fs.readFileSync(path.join(here, "page.html"));
  const server = createServer((_, res) => res.end(page_html)).listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  const url = `http://localhost:${server.address().port}/`;

  const ctx = await chromium.launchPersistentContext(userData, {
    headless: true,
    channel: "chromium", // the headless shell does not load extensions
    env,
    args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`],
  });

  try {
    const page = await ctx.newPage();
    await page.goto(url);

    await page.click("#create");
    await page.waitForFunction(() => window.results.create, null, { timeout: 60000 });
    const created = await page.evaluate(() => window.results.create);
    assert.ok(created.ok, `create failed: ${JSON.stringify(created)}`);
    assert.equal(created.isPKC, true);
    assert.equal(created.alg, -7);
    assert.equal(created.clientData.type, "webauthn.create");
    assert.equal(created.clientData.origin, url.replace(/\/$/, ""));

    const stored = run("gopass", ["ls", "--flat"]);
    assert.match(stored, /passkeys\/localhost\//, `passkey not stored:\n${stored}`);

    await page.click("#get");
    await page.waitForFunction(() => window.results.get, null, { timeout: 60000 });
    const got = await page.evaluate(() => window.results.get);
    assert.ok(got.ok, `get failed: ${JSON.stringify(got)}`);
    assert.equal(got.id, created.id);
    assert.equal(got.type, "webauthn.get");
    assert.equal(got.userHandle, "dummy-handle");

    // The relying party's check: the signature over authData || SHA-256(clientDataJSON).
    const spki = Buffer.from(created.json.response.publicKey, "base64url");
    const key = createPublicKey({ key: spki, format: "der", type: "spki" });
    const signed = Buffer.concat([Buffer.from(got.authData), createHash("sha256").update(Buffer.from(got.clientDataJSON)).digest()]);
    assert.ok(verify("sha256", signed, key, Buffer.from(got.signature)), "assertion signature does not verify");

    const asked = fs.readFileSync(pinlog, "utf8").split("\n").filter((l) => l.startsWith("CONFIRM")).length;
    assert.equal(asked, 2, "the user must be asked once for create and once for get");

    // Derived passkeys: set up the user, the key fingerprint and S2.
    run("gopass-spectre", ["config", "--user", vectors.user]);
    run("gopass-spectre", ["--secret-stdin", "-p", "fingerprint.example"], SECRET + "\n");
    run("gopass-spectre", ["s2", "import"], vectors.s2["0"].hex + "\n");

    for (const alg of [-7, -8]) {
      await page.evaluate((a) => { window.alg = a; window.results.createDerived = undefined; }, alg);
      await page.click("#create-derived");
      await page.waitForFunction(() => window.results.createDerived, null, { timeout: 60000 });
      const derived = await page.evaluate(() => window.results.createDerived);
      assert.ok(derived.ok, `derived create failed: ${JSON.stringify(derived)}`);
      assert.equal(derived.rawLen, 33, "an spk1 credential ID has 33 bytes");
      assert.equal(derived.alg, alg);
      assert.equal(derived.flags & 0x1d, 0x1d, "UP, UV (typed secret), BE and BS");

      const records = run("gopass-spectre", ["passkey", "ls", "localhost"]);
      const entry = records.split("\n").find((l) => l.includes(derived.id))?.split("\t")[0];
      assert.ok(entry?.startsWith("spectre/passkeys/localhost/"), `no record:\n${records}`);
      assert.doesNotMatch(run("gopass", ["show", "-f", entry]), /passkey:|PRIVATE/, "a record holds no key");

      await page.evaluate((id) => { window.allowId = id; }, derived.id);
      for (const recorded of [true, false]) {
        if (!recorded) run("gopass-spectre", ["passkey", "rm", entry]); // the key is derived again
        await page.click("#get-allow");
        await page.waitForFunction(() => window.results.getAllow, null, { timeout: 60000 });
        const got = await page.evaluate(() => window.results.getAllow);
        assert.ok(got.ok, `derived get (record ${recorded}) failed: ${JSON.stringify(got)}`);
        assert.equal(got.id, derived.id);
        assert.equal(got.userHandle, recorded ? "derived-handle" : null);
        assert.ok(checkSignature(derived.json.response.publicKey, got), "derived assertion does not verify");
      }
    }

    const typed = fs.readFileSync(pinlog, "utf8").split("\n").filter((l) => l.startsWith("GETPIN")).length;
    assert.equal(typed, 6, "the master secret is asked once per derived ceremony");

    console.log("browser passkey e2e: ok");
  } finally {
    await ctx.close();
    server.close();
  }
} finally {
  fs.rmSync(home, { recursive: true, force: true });
}
