# gopass-spectre: step 1 research and decisions

Date: 2026-12-03. Status: draft for Ash to review.

## TL;DR

| Question | Decision |
|---|---|
| Spectre or Kaster? | **Spectre v3 is the API.** Kaster is a strict subset of it (same scrypt and HMAC parameters, same templates and scopes). Kaster has no derived keys, key context, TOTP counter or stateful types. |
| go-spectre or reimplement? | **Reimplement** (about 200 lines of Go). go-spectre matches Kaster on 8 of 8 upstream vectors, but it is GPL-3.0, has no key context or DeriveKey, and Spectre's default template differs from Kaster's. |
| Bridge or soft fork of gopass? | **Bridge. No gopass fork is needed.** Phases 1 and 4 work on public `pkg/gopass/api` and `pkg/passkey`. Phase 3 (derive on request in the browser) needs a small change in **gopass-jsonapi**, not gopass. It should be upstreamed, with a jsonapi fork only as a fallback. |
| Passkey PRs | **Both merged.** gopass#3709 landed on master on 2026-11-23 (`624ca04`). gopass-jsonapi#259 landed on master (`4000bda`). |
| Go and gopass versions | gopass master needs **Go 1.26**. We build against gopass master. |
| Nix | One `package.nix` (buildGoModule), wrapped by both `flake.nix` and a plain `default.nix`, following vic's dendritic-unflake layout. |

## 1. Kaster `core/` (compatibility target)

Source: `GisoBartels/kaster@645bdeb` (2026-07-31), `core/src/commonMain`. **Kaster has no LICENSE file**, so we copy no code. We only use its output as test data.

- **User key:** `scrypt(secret, salt, N=32768, r=8, p=2, len=64)`. The salt is `"com.lyndir.masterpassword" ‖ BE32(len(user)) ‖ user`.
- **Site key:** `HMAC-SHA256(userKey, scope ‖ BE32(len(site)) ‖ site ‖ BE32(counter))`.
- **Scopes:** Authentication uses `com.lyndir.masterpassword`, Identification uses `…masterpassword.login`, and Recovery uses `…masterpassword.answer`.
- **Templates:** the template is `templates[siteKey[0] % n]`, and character *i* is `class[siteKey[i+1] % len(class)]`.
  - Maximum: `anoxxxxxxxxxxxxxxxxx`, `axxxxxxxxxxxxxxxxxno`
  - Long: the 21 `Cvcv…no` variants (the same as Spectre)
  - Medium: `CvcnoCvc`, `CvcCvcno`. Short: `Cvcn`. Basic: `aaanaaan`, `aannaaan`, `aaannaaa`. PIN: `nnnn`
  - Name: `cvccvcvcv`. Phrase: `cvcc cvc cvccvcv cvc`, `cvc cvccvcvcv cvcv`, `cv cvccv cvc cvcvccv`
- **Character classes:** V, C, v, c, A, a, n, o (`@&%?,=[]_:-+*$#!'^~;()/.`), x (`…0-9!@#$%^&*()`), and space. These are identical to Spectre's.
- **App defaults:** scope Authentication, counter 1, type **Maximum**. Spectre and go-spectre default to **Long**, so our CLI uses Maximum to match Kaster.
- **Quirk:** Kaster measures lengths with Kotlin `String.length`, which counts UTF-16 units. Spectre v3 counts UTF-8 bytes (`strlen`). The two only diverge when a user name or site name is not ASCII. See §5.

## 2. Spectre (the most complete API)

Source: the official C reference, `gitlab.com/spectre.app/api` (GPL-3.0). Spectre v3 has everything Kaster has, plus:

- **Key context.** `site salt ‖= BE32(len(ctx)) ‖ ctx` is used for Recovery questions. It is also the natural hook for passkeys: the context would be the RP ID or user handle.
- **DeriveKey result type:** `blake2b(siteKey)` with 128 to 512 bits, base64 encoded. **This is the seed we would build derived passkeys on (phase 4).**
- **Counter 0 is TOTP-like:** a 5-minute time window.
- **Stateful types:** Personal (AES-encrypted with the site key) and Device-private. We leave these out, because gopass already stores secrets.
- **Algorithm versions v0 to v2:** these were old, buggy length handling. We skip them, because Ash has no existing passwords to reproduce.

## 3. go-spectre evaluation

`go.jolheiser.com/go-spectre@d4934212` (2025-10-02, Go 1.23, deps x/crypto and atotto/clipboard).

- **Correctness:** 8 of 8 Kaster upstream vectors match (Bender, BiteMyShinyMetalAss!, and so on), covering every scope, counters 1 and 3, and a non-ASCII master secret.
- **Gaps:** there's no key context and no DeriveKey, its default template is Long rather than Maximum, and it pulls in a clipboard library that doesn't handle Wayland.
- **License:** GPL-3.0, so importing it makes the binary GPL.
- **Verdict:** reimplement from the published algorithm. It's small, and we control the versioning that the project rule ("no output change without a version bump") requires. We will cross-check against go-spectre and Spectre's `spectre_tests.xml` in tests.

## 4. gopass integration: bridge vs fork

gopass master is `bc2f64c` (2026-12-03). Its module needs `go 1.26.0`.

- **`pkg/gopass/api`** is public and "best-effort stable" (ADR A-12, with deprecation windows). It offers Get, Set, List, Remove, Rename and Sync on `gopass.Secret`, including key-value metadata. That covers storing per-site metadata (`spectre/<site>` with counter, template, scope and context) and an opt-in master-secret entry. **Phase 1 needs no fork.**
- **Hooks are disabled** (CVE-2023-24055 mitigation), so they can't be used for integration.
- **`pkg/passkey`** (from #3709) is public. `Credential` has exported fields, including `Key crypto.Signer` (P-256, Ed25519 or RSA). There's also `Store.Put` and `Authenticator`. A derived passkey can be built outside gopass by setting `Key` to a deterministically derived key. The package says "no stability guarantee yet", so we pin versions.
- **gopass-jsonapi** answers `getLogin` with `sec.Password()`, following `gopass://` refs only. For **derive on request** in the browser, jsonapi needs one new hook: when an entry is marked as a spectre entry, call a resolver. That's a small patch in **jsonapi, not gopass**. The plan is to propose it upstream as a generic "password resolver" or plugin, and keep a jsonapi soft fork as the fallback.
- **Conclusion:** use the **bridge.** The only possible fork is gopass-jsonapi, in phase 3, and only if upstream declines.

## 5. Test vectors

Generated by running Kaster's own `core` code (unmodified, on the JVM) with dummy inputs only. The vectors cover every type and scope combination, counters (0, 1, 2, 3, 255, 256, 65536, 2³¹−1, −1), empty fields, non-ASCII secrets and names, IDN versus punycode site names, and a 200-character user name.

File: `testdata/kaster-vectors.json`, 43 vectors. `tools/kaster-vecgen/` explains how to regenerate it.

**Cross-check with go-spectre (a Spectre v3 implementation): 40 of 43 match.** The 3 that differ are exactly the edge cases predicted above:

| Case | Why Kaster differs |
|---|---|
| Non-ASCII user name (`dümmy`) | Kaster counts the length in UTF-16 units (5), but Spectre v3 counts UTF-8 bytes (6). |
| IDN site (`bücher.example`) | The same cause, in the site salt. The punycode form `xn--bcher-kva.example` **matches**. |
| User name of 200 characters or more | **This is a Kaster JVM bug.** The scrypt salt is passed through `ByteArray.decodeToString()`, so any length byte ≥ 0x80 (names of 128+ characters) turns into U+FFFD. |

A non-ASCII master secret, a 200-character site name and every counter, including 0, −1 and 2³¹−1, all match.

**Recommendation:** implement Spectre v3 (byte lengths), and turn IDN sites into punycode before deriving. Then for any input Ash will realistically use, the CLI, the Kaster app and the official Spectre apps all give the same output. We keep the 3 divergent vectors as documented "known Kaster differences" tests.

## 6. Nix packaging

I checked both repos.
- **[vic/dungeon](https://github.com/vic/dungeon)** is a drop-in replacement for Den (`github:denful/den`), built on Gen. It works with flakes, and you swap it in with `--override-input den github:vic/dungeon`. Den also ships a `noflake` template.
- **[vic/yen](https://github.com/vic/yen)** is pure Nix and has zero dependencies. Its `noflake` template is a plain `default.nix` that pulls sources with `builtins.fetchTarball`, or pins them through `npins` and `--arg`.

So we ship three things:
- `nix/package.nix`: a `buildGoModule` (Go 1.26), with `wl-clipboard` on the runtime PATH and a pinned `vendorHash`.
- `default.nix`: `{ pkgs ? import <nixpkgs> {} }: pkgs.callPackage ./nix/package.nix {}`. Yen, or any setup without flakes, uses it with `import (fetchTarball ".../gopass-spectre/archive/<rev>.tar.gz") { inherit pkgs; }`.
- `flake.nix`: `packages`, `overlays.default` and `devShells`. Your current Den/dungeon config adds it as an input and puts it in an aspect's `home.packages`.

Later we could also ship ready-made Den and Yen aspects (for example a `gopass-spectre` aspect that installs the binary and sets up gopass). That would be optional, because the package works on its own.

## 7. Open items for Ash

1. ~~GitHub repo~~ Resolved: use the private `indeterminate-systems/gopass-spectre` repo.
2. ~~Names with accents~~ Resolved: match Spectre v3 (UTF-8 byte lengths), and convert IDN sites to punycode. Ash decided this on 2026-12-03.
3. ~~Links for vic/dungeon and Yen~~ Resolved (see §6).
