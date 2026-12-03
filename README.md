# gopass-spectre

Derives [Spectre](https://spectre.app) (v3) passwords, which are also compatible with [Kaster](https://github.com/GisoBartels/kaster). Per-site settings are kept in [gopass](https://github.com/gopasspw/gopass). **Derived passwords are never stored.**

```console
$ gopass-spectre config --user "Your Name"     # once
$ gopass-spectre github.com                    # prompts for the master secret, copies to the clipboard
$ gopass-spectre set github.com --type long    # remember settings for a site
$ gopass-spectre set github.com --bump         # rotate: counter + 1
$ gopass-spectre -p github.com                 # print instead of copying
$ gopass-spectre --login github.com            # derived login name
$ gopass-spectre --answer mother github.com    # derived security answer for one question
$ gopass-spectre ls
```

## How it works

- **Algorithm:** Spectre v3, recorded as `algorithm: spectre-v3` in every site entry. Output never changes without a new algorithm version. Tests pin it to 43 vectors produced by Kaster's own code (`testdata/`).
- **Defaults:** they match Kaster: type `maximum`, counter 1. Accented site names are converted to punycode (`bücher.example` → `xn--bcher-kva.example`) so that Kaster and Spectre agree. See [docs/step1-decisions.md](docs/step1-decisions.md).
- **Storage:** settings live in gopass under `spectre/` (change it with `--prefix` or `GOPASS_SPECTRE_PREFIX`):
  - `spectre/config`: `user`, an optional `secret-entry`, and `key-id`, a SHA-256 fingerprint of the master key that catches a mistyped master secret. With S2: `s2-entry`, `s2-id` (its fingerprint) and `passkeys`.
  - `spectre/sites/<site>`: `counter`, `type`, `login-type`, an optional `spectre-user` (a different Spectre user name for this site) and an optional `login` (the user name the browser fills in, or `derived`). The password line stays empty.
- **Master secret:** prompted for on the terminal by default. `--secret-stdin` reads it from stdin. With `config --secret-entry NAME` you can opt in to reading it from a gopass entry, and `--ask` prompts anyway. It is never accepted as a command-line argument.
- **Clipboard:** uses gopass's clipboard code (wl-copy on Wayland, xclip/xsel on X11), which clears the clipboard after 45s (`--clip-timeout`).
- **Password rules:** if Apple's [password-manager-resources](https://github.com/apple/password-manager-resources) has a rule for the site (as embedded in gopass), gopass-spectre warns when the result breaks it and suggests a type that fits. This never changes the output.
- `--stateless` doesn't touch gopass at all.

> Anyone who has your master secret and user name can derive every password. Choose a long master secret.

## Browser

There are two parts, and both talk to the browser through gopass's own native messaging host (`com.justwatch.gopass`).

1. **Password autofill** with the normal [gopassbridge](https://github.com/gopasspw/gopassbridge) extension. `gopass-spectre jsonapi listen` sits in front of `gopass-jsonapi`. When the browser asks for a `spectre/sites/<site>` entry, it derives the password on the spot (asking for the master secret with pinentry, or reading your secret entry). Every other request goes to `gopass-jsonapi` unchanged.
2. **Passkeys** with the small extension in [`extension/`](extension). It takes over `navigator.credentials.create/get` on top-level HTTPS pages (and `http://localhost`). Without S2 (see [Derived passkeys](#derived-passkeys)), gopass stores the passkey under `passkeys/<rp-id>/` and asks you to confirm each use with pinentry. With S2, new passkeys are derived instead. If there is no passkey for a site, the browser's own WebAuthn runs as usual. No other browser extension supports gopass passkeys yet.

Set it up once. **With Nix and Home Manager, `programs.gopass-spectre.browser.enable` does all of this except loading the extension** (see [Install with Nix](#install-with-nix)). By hand:

```console
$ gopass-jsonapi configure --browser chrome      # or firefox; needs gopass-jsonapi from master
```

Then edit the two files it wrote:

- In `gopass_wrapper.sh`, change the last line to `exec gopass-spectre jsonapi listen`. Make sure the wrapper's `PATH` can find both `gopass-spectre` and `gopass-jsonapi` (with home-manager, add `/etc/profiles/per-user/$USER/bin`). Set `GOPASS_SPECTRE_JSONAPI` if `gopass-jsonapi` lives somewhere else.
- In `com.justwatch.gopass.json`, add the passkey extension next to gopassbridge:
  - Chrome/Chromium: `"chrome-extension://cahnmgainippjaplhkhhgaflkhmnimpf/"` in `allowed_origins`. The ID is fixed by the `key` in `extension/manifest.json`.
  - Firefox: `"passkeys@gopass-spectre"` in `allowed_extensions`.

Load the extension: in Chrome open `chrome://extensions`, turn on Developer mode and choose **Load unpacked** → `extension/`. For Firefox, run `extension/build-firefox.sh` first. It writes `extension/dist/firefox`, which has Firefox's own manifest. Then use `about:debugging` → **Load Temporary Add-on** and pick `manifest.json` in that folder (the add-on is unsigned, so it stays only until restart unless you use Developer Edition or Nightly with `xpinstall.signatures.required` off).

To fill in a user name for a site: `gopass-spectre set github.com --username me@example.com`, or `--username derived` to use the derived login.

## Derived passkeys

Passkeys can be derived like passwords, so a lost store doesn't lose them. They need a **second secret, S2**: a leaked master secret alone derives nothing. The scheme is `spk1`, specified in the "Derived passkeys spec (spk1)" doc and pinned by `testdata/spk1-vectors.json`, which an independent Python implementation (`tools/spk1-ref/`) produced.

S2 is a 32-byte [BIP-85](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki) HEX child of a BIP-39 mnemonic. Write the mnemonic down offline: it and your master secret bring back every derived passkey.

```console
$ bipsea mnemonic -n 24                                    # once; write it down, offline
$ read -rs words; echo "$words" | bipsea validate | bipsea xprv | bipsea derive -a hex -n 32 -i 0 | gopass-spectre s2 import; unset words
S2 stored in spectre/s2 (s2-id 1a2b3c4d).
$ gopass-spectre -p github.com                              # once, if you never derived a password: saves the key fingerprint
$ gopass-spectre config                                     # passkeys: derived
```

- **Creating:** in the browser, a new passkey is derived (ES256, or Ed25519 when it's the site's first choice). The pinentry asks for your master secret; typing it is both the consent and the user verification (UV). With `config --secret-entry`, you confirm instead, which is **not** reported as verified; a site that requires verification still gets the master secret dialog. A mistyped secret creates nothing (the key fingerprint is checked).
- **Records:** `spectre/passkeys/<rp-id>/<account>` keeps the credential ID, user handle and names, never a key. `gopass-spectre passkey ls` lists them, `passkey rm` forgets one (remove the passkey in the site's settings too). The key is derived again from the credential ID, so a site that names its passkeys (most do once you entered your user name) still works without the record.
- **Stored passkeys** keep working next to derived ones. `config --passkeys stored` makes the browser store new passkeys in gopass again.
- **Passwords with S2:** `gopass-spectre set <site> --algorithm s2` (`spectre-v3-s2`) mixes S2 into a site's passwords too. That changes them, so it is opt-in per site. Kaster and Spectre can't derive these.

> Losing S2 (and its mnemonic) loses every derived passkey and `spectre-v3-s2` password. Anyone with both your master secret and S2 can derive all of them.

## Install with Nix

The repo is private, so use a URL your Nix can authenticate to: `github:` with an `access-tokens` setting in `nix.conf`, or `git+ssh://git@github.com/indeterminate-systems/gopass-spectre`.

### Den or vic/dungeon

The flake publishes two Den aspects in the `gopass-spectre` namespace:

- `gopass-spectre.cli`: gopass-spectre, plus gopass built from master.
- `gopass-spectre.browser`: everything in `cli`, plus browser autofill and passkeys. That covers gopass-jsonapi from master, the native messaging host for Chromium, Chrome, Brave and Firefox, and the passkey extension linked at `~/.local/share/gopass-spectre/extension`.

```nix
# flake input
inputs.gopass-spectre.url = "git+ssh://git@github.com/indeterminate-systems/gopass-spectre";
inputs.gopass-spectre.inputs.nixpkgs.follows = "nixpkgs";

# modules/gopass-spectre.nix
{ inputs, gopass-spectre, ... }:
{
  imports = [ (inputs.den.namespace "gopass-spectre" [ inputs.gopass-spectre ]) ];
  den.aspects.ash.includes = [ gopass-spectre.browser ];
  # Optional settings go through the same homeManager class:
  den.aspects.ash.homeManager = { pkgs, ... }: {
    programs.gopass-spectre.browser.pinentryPackage = pkgs.pinentry-gnome3;
  };
}
```

Your user needs the `homeManager` class (`den.schema.user.classes`), as in Den's default template.

### Home Manager without Den

```nix
imports = [ inputs.gopass-spectre.homeManagerModules.default ];   # flakes
imports = [ "${gopass-spectre-src}/nix/hm-module.nix" ];           # no flakes (Yen, npins)
programs.gopass-spectre = {
  enable = true;
  browser.enable = true;
  # browser.browsers = [ "chromium" "firefox" ];   # default: chromium google-chrome brave firefox
  # browser.pinentryPackage = pkgs.pinentry-gnome3;
  # prefix = "spectre";
};
```

After switching, load the extension once. In Chrome, choose **Load unpacked** → `~/.local/share/gopass-spectre/extension/chromium`. In Firefox, load `~/.local/share/gopass-spectre/extension/firefox/manifest.json`. The path stays the same across updates, so the browser picks up a new version when it restarts.

### Packages only

Flake outputs:
- `packages.<system>.{default,gopass,gopass-jsonapi,extension}`
- `overlays.default` (`gopass-spectre`, `gopass-master`, `gopass-jsonapi-master`)
- `homeManagerModules.default`
- `denful`

Without flakes, `import <src> { inherit pkgs; }` is the gopass-spectre package. It also has `.gopass`, `.gopass-jsonapi`, `.homeManagerModule` and `.denful`.

gopass and gopass-jsonapi are pinned to master commits in `nix/gopass-master.json`. `nix/update-gopass.sh` moves the pins to the latest master. `nix-build` in this repo uses the nixpkgs pinned in `nix/sources.nix`.

## Development

```console
$ nix develop        # or: nix-shell -p go gopass
$ go test ./...
$ nix-build tests/nix/home.nix --arg home-manager <home-manager src>   # Home Manager module
$ go install ./cmd/gopass-spectre && tests/e2e.sh   # needs gopass and gopass-jsonapi on PATH; uses a temporary store
$ node tests/browser/passkey.test.mjs                 # passkeys in real Chromium; needs playwright too
```

Only dummy secrets are used in tests.
