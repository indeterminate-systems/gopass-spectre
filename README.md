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
  - `spectre/config`: `user`, an optional `secret-entry`, and `key-id`, a SHA-256 fingerprint of the master key that catches a mistyped master secret.
  - `spectre/sites/<site>`: `counter`, `type`, `login-type`, an optional `spectre-user` (a different Spectre user name for this site) and an optional `login` (the user name the browser fills in, or `derived`). The password line stays empty.
- **Master secret:** prompted for on the terminal by default. `--secret-stdin` reads it from stdin. With `config --secret-entry NAME` you can opt in to reading it from a gopass entry, and `--ask` prompts anyway. It is never accepted as a command-line argument.
- **Clipboard:** uses gopass's clipboard code (wl-copy on Wayland, xclip/xsel on X11), which clears the clipboard after 45s (`--clip-timeout`).
- **Password rules:** if Apple's [password-manager-resources](https://github.com/apple/password-manager-resources) has a rule for the site (as embedded in gopass), gopass-spectre warns when the result breaks it and suggests a type that fits. This never changes the output.
- `--stateless` doesn't touch gopass at all.

> Anyone who has your master secret and user name can derive every password. Choose a long master secret.

## Browser

There are two parts, and both talk to the browser through gopass's own native messaging host (`com.justwatch.gopass`).

1. **Password autofill** with the normal [gopassbridge](https://github.com/gopasspw/gopassbridge) extension. `gopass-spectre jsonapi listen` sits in front of `gopass-jsonapi`. When the browser asks for a `spectre/sites/<site>` entry, it derives the password on the spot (asking for the master secret with pinentry, or reading your secret entry). Every other request, passkeys included, goes to `gopass-jsonapi` unchanged.
2. **Passkeys** with the small extension in [`extension/`](extension). It takes over `navigator.credentials.create/get` on top-level HTTPS pages (and `http://localhost`) and hands them to gopass, which stores the passkey under `passkeys/<rp-id>/` and asks you to confirm each use with pinentry. If gopass has no passkey for a site, the browser's own WebAuthn runs as usual. No other browser extension supports gopass passkeys yet.

Set it up once:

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

## Install with Nix

With flakes (for example Den or vic/dungeon), add the input and use `packages.<system>.default` or `overlays.default`:

```nix
inputs.gopass-spectre.url = "github:indeterminate-systems/gopass-spectre";
inputs.gopass-spectre.inputs.nixpkgs.follows = "nixpkgs";
# in an aspect / home-manager module:
home.packages = [ inputs.gopass-spectre.packages.${pkgs.system}.default ];
```

Without flakes (for example vic/yen or npins):

```nix
gopass-spectre = import (builtins.fetchTarball "https://github.com/indeterminate-systems/gopass-spectre/archive/main.tar.gz") { inherit pkgs; };
```

`nix-build` in this repo uses the nixpkgs pinned in `nix/sources.nix`.

## Development

```console
$ nix develop        # or: nix-shell -p go gopass
$ go test ./...
$ go install ./cmd/gopass-spectre && tests/e2e.sh   # needs gopass and gopass-jsonapi on PATH; uses a temporary store
$ node tests/browser/passkey.test.mjs                 # passkeys in real Chromium; needs playwright too
```

Only dummy secrets are used in tests.
