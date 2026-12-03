# Builds a Home Manager generation with programs.gopass-spectre and checks the
# files it writes. Run: nix-build tests/nix/home.nix --arg home-manager <path>
{
  pkgs ? import (import ../../nix/sources.nix).nixpkgs { },
  home-manager,
}:
let
  hm = import "${home-manager}/modules" {
    inherit pkgs;
    configuration = {
      imports = [ ../../nix/hm-module.nix ];
      home.username = "dummy";
      home.homeDirectory = "/home/dummy";
      home.stateVersion = "25.11";
      programs.gopass-spectre = {
        enable = true;
        browser.enable = true;
        browser.pinentryPackage = pkgs.pinentry-curses;
      };
    };
  };
  gen = hm.activationPackage;
in
pkgs.runCommand "gopass-spectre-hm-test" { nativeBuildInputs = [ pkgs.jq ]; } ''
  files=${gen}/home-files
  chrome=$files/.config/chromium/NativeMessagingHosts/com.justwatch.gopass.json
  ff=$files/.mozilla/native-messaging-hosts/com.justwatch.gopass.json
  jq -e '.allowed_origins | index("chrome-extension://cahnmgainippjaplhkhhgaflkhmnimpf/")' $chrome
  jq -e '.allowed_origins | index("chrome-extension://kkhfnlkhiapbiehimabddjbimfaijdhk/")' $chrome
  jq -e '.allowed_extensions | index("passkeys@gopass-spectre")' $ff
  test -f $files/.config/google-chrome/NativeMessagingHosts/com.justwatch.gopass.json
  test -f $files/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.justwatch.gopass.json
  host=$(jq -r .path $chrome)
  grep -q 'jsonapi listen' $host
  grep -q 'GOPASS_SPECTRE_JSONAPI=/nix/store/.*gopass-jsonapi' $host
  grep -q pinentry-curses $host
  test -f $files/.local/share/gopass-spectre/extension/chromium/manifest.json
  test -f $files/.local/share/gopass-spectre/extension/firefox/manifest.json
  test -x ${gen}/home-path/bin/gopass-spectre
  test -x ${gen}/home-path/bin/gopass
  test -x ${gen}/home-path/bin/gopass-jsonapi
  echo ok > $out
''
