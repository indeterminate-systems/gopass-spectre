# The passkey browser extension, ready to load: chromium/ (Chrome, Chromium,
# Brave, ...) and firefox/ (built with extension/build-firefox.sh).
{ lib, runCommand }:

runCommand "gopass-spectre-extension"
  {
    src = lib.fileset.toSource {
      root = ../extension;
      fileset = ../extension;
    };
  }
  ''
    mkdir -p $out/chromium
    cp $src/background.js $src/bridge.js $src/inject.js $src/manifest.json $out/chromium/
    sh $src/build-firefox.sh $out/firefox >/dev/null
  ''
