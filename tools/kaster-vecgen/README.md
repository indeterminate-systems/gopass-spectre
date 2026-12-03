# kaster-vecgen

Regenerates `testdata/kaster-vectors.json` by running Kaster's own `core` code (GisoBartels/kaster@645bdeb) unmodified on the JVM.
The only change is that `expect`/`actual` is flattened so the code builds as plain Kotlin/JVM. Kaster has no license, so its sources are not committed here.

1. Copy `core/src/commonMain/kotlin/app/passwordkaster/core/*.kt` and `core/src/jvmMain/.../CryptoJvm.kt` into `src/main/kotlin/`.
2. Drop the `expect` declarations from `Crypto.kt`, and change `actual` to plain `internal` in `CryptoJvm.kt`.
3. Add `Gen.kt` from this folder.
4. Run `JAVA_TOOL_OPTIONS=-Dstdout.encoding=UTF-8 gradle -q run > vectors.json`. Without the UTF-8 flag, any non-ASCII input is written out as `?`.

Inputs are dummy values only.
