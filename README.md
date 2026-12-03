# gopass-spectre

A gopass helper that derives Spectre/Kaster-style passwords without storing them. Passkeys come later.

Status: **design phase.** See [docs/step1-decisions.md](docs/step1-decisions.md).

- `testdata/kaster-vectors.json`: 43 test vectors produced by Kaster's own code, using dummy inputs only.
- `tools/kaster-vecgen/`: how to regenerate the vectors.

Rules: never log, commit or pass a master secret as a command-line argument. Use dummy secrets only in tests.
