# Entry point without flakes (for example Yen, npins or plain nix-build).
#
#   nix-build                       # gopass-spectre, with the pinned nixpkgs in nix/sources.nix
#   nix-build -A gopass             # gopass from master (also: -A gopass-jsonapi)
#   import ./. { inherit pkgs; }    # with your nixpkgs
#
# The result is the gopass-spectre package, with extra attributes:
#   gopass, gopass-jsonapi   master builds that support passkeys
#   homeManagerModule        programs.gopass-spectre (CLI, browser host, extension)
#   denful                   Den aspects, for den.namespace
{
  pkgs ? import (import ./nix/sources.nix).nixpkgs { },
}:
let
  gopass-spectre = pkgs.callPackage ./nix/package.nix { };
in
gopass-spectre
// pkgs.callPackage ./nix/gopass-master.nix { }
// {
  homeManagerModule = ./nix/hm-module.nix;
  denful = import ./nix/den.nix;
}
